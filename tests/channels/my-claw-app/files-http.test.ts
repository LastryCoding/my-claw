import { describe, test, expect } from "bun:test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { handleUpload, serveMedia, type MyClawAppFilesDeps } from "../../../src/channels/my-claw-app/files-http.ts";
import { SessionFileStore, type SessionFile } from "../../../src/channels/my-claw-app/files.ts";

const execFileAsync = promisify(execFile);

/**
 * The name of an uploaded file, across the wire.
 *
 * An HTTP header value is ISO-8859-1. Both clients percent-encode the name for that reason (the
 * browser because it would otherwise send mojibake, the phone because OkHttp throws outright on a
 * value outside the range), and the server is the only place that can undo it.
 */

function depsRecording(seen: string[]): MyClawAppFilesDeps {
  const files = {
    saveStream(_owner: string, _thread: string, filename: string): Promise<SessionFile> {
      seen.push(filename);
      return Promise.resolve({
        id: "file-1",
        filename,
        type: "file",
        mimeType: "application/pdf",
        sizeBytes: 3,
      } as SessionFile);
    },
  } as unknown as SessionFileStore;
  return { files, media: new Map(), mediaOrder: [], thumbnails: new Map() };
}

function upload(name: string | null): Request {
  const headers: Record<string, string> = { "x-thread-id": "t1" };
  if (name !== null) headers["x-filename"] = name;
  return new Request("http://localhost/upload", { method: "POST", body: "pdf", headers });
}

describe("upload filename", () => {
  test("a percent-encoded name is stored as the name the owner typed", async () => {
    const seen: string[] = [];
    const response = await handleUpload(depsRecording(seen), "neras", upload(encodeURIComponent("résumé final.pdf")));

    expect(response.status).toBe(200);
    // Without the decode this was stored, listed and downloaded as r%C3%A9sum%C3%A9%20final.pdf.
    expect(seen).toEqual(["résumé final.pdf"]);
  });

  test("a plain ascii name is untouched", async () => {
    const seen: string[] = [];
    await handleUpload(depsRecording(seen), "neras", upload("report.pdf"));

    expect(seen).toEqual(["report.pdf"]);
  });

  test("a name carrying a literal percent is kept rather than dropped", async () => {
    const seen: string[] = [];
    // decodeURIComponent throws on this: an older client that never encoded still gets its file.
    await handleUpload(depsRecording(seen), "neras", upload("100% done.pdf"));

    expect(seen).toEqual(["100% done.pdf"]);
  });

  test("a missing name falls back instead of writing an empty one", async () => {
    const seen: string[] = [];
    await handleUpload(depsRecording(seen), "neras", upload(null));

    expect(seen).toEqual(["attachment"]);
  });
});

describe("serveMedia previews and cache headers", () => {
  test("an image answers ?thumb=1 with a cached, smaller JPEG, and the original keeps its bytes", async () => {
    const dir = await mkdtemp(join(tmpdir(), "serve-media-"));
    const source = join(dir, "big.png");
    await execFileAsync("ffmpeg", ["-y", "-f", "lavfi", "-i", "mandelbrot=size=1600x1200:rate=1", "-frames:v", "1", source]);
    const original = new Uint8Array(await readFile(source));

    const files = new SessionFileStore();
    const deps: MyClawAppFilesDeps = { files, media: new Map(), mediaOrder: [], thumbnails: new Map() };
    const saved = await files.save("neras", "t-thumb", "shot.png", original);

    const preview = await serveMedia(deps, saved.id, "neras", true);
    expect(preview.status).toBe(200);
    expect(preview.headers.get("content-type")).toBe("image/jpeg");
    const previewBytes = new Uint8Array(await preview.arrayBuffer());
    expect(previewBytes.length).toBeGreaterThan(0);
    expect(previewBytes.length).toBeLessThan(original.byteLength / 2);
    expect(preview.headers.get("cache-control")).toBe("private, max-age=31536000, immutable");

    // Generated once: the next request gets the very same bytes from the thumb store.
    const again = await serveMedia(deps, saved.id, "neras", true);
    expect(new Uint8Array(await again.arrayBuffer())).toEqual(previewBytes);

    // The viewer's copy is still the untouched original, with the same long cache header.
    const whole = await serveMedia(deps, saved.id, "neras", false);
    expect(whole.headers.get("content-type")).toBe("image/png");
    expect(whole.headers.get("cache-control")).toBe("private, max-age=31536000, immutable");
    expect(new Uint8Array(await whole.arrayBuffer())).toEqual(original);

    // A media kind with no preview answers 404, as a missing id does.
    const doc = await files.save("neras", "t-thumb", "notes.txt", new TextEncoder().encode("hi"));
    expect((await serveMedia(deps, doc.id, "neras", true)).status).toBe(404);
    expect((await serveMedia(deps, "no-such-id", "neras", true)).status).toBe(404);
  });

  test("a picture too small to need a preview is served as itself under ?thumb=1", async () => {
    const files = new SessionFileStore();
    const deps: MyClawAppFilesDeps = { files, media: new Map(), mediaOrder: [], thumbnails: new Map() };
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    const saved = await files.save("neras", "t-small", "shot.png", png);

    const thumb = await serveMedia(deps, saved.id, "neras", true);
    expect(thumb.status).toBe(200);
    expect(thumb.headers.get("content-type")).toBe("image/png");
    expect(new Uint8Array(await thumb.arrayBuffer())).toEqual(png);
  });
});
