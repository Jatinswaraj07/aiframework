import { unzipSync, strFromU8 } from "fflate";

export const MAX_FILE_BYTES = 10 * 1024 * 1024;

export const ALLOWED_FILE_TYPES: Record<string, { ext: string[]; mime: string[] }> = {
  pdf: { ext: ["pdf"], mime: ["application/pdf"] },
  docx: {
    ext: ["docx"],
    mime: ["application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
  },
  txt: { ext: ["txt"], mime: ["text/plain"] },
};

/** Strips path components and unsafe characters from a client-supplied filename. */
export function sanitizeFilename(name: string): string {
  const base = (name ?? "file").split(/[\\/]/).pop() ?? "file";
  const cleaned = base
    .replace(/\.\./g, "_")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/^\.+/, "_")
    .slice(0, 120);
  return cleaned || "file";
}

export function detectKind(filename: string, mime: string): "pdf" | "docx" | "txt" | null {
  const ext = sanitizeFilename(filename).split(".").pop()?.toLowerCase() ?? "";
  for (const [kind, spec] of Object.entries(ALLOWED_FILE_TYPES)) {
    if (spec.ext.includes(ext) && (spec.mime.includes(mime) || mime === "" || mime === "application/octet-stream")) {
      return kind as "pdf" | "docx" | "txt";
    }
  }
  return null;
}

function magicOk(kind: string, bytes: Uint8Array): boolean {
  if (kind === "pdf") return bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46;
  if (kind === "docx") return bytes[0] === 0x50 && bytes[1] === 0x4b;
  return true;
}

/**
 * Extracts plain text from a document. Content is only ever parsed as inert
 * data — no macro, script or embedded program is executed.
 */
export async function extractText(
  kind: "pdf" | "docx" | "txt",
  bytes: Uint8Array,
): Promise<{ text: string; error?: string }> {
  if (bytes.byteLength === 0) return { text: "", error: "The file is empty." };
  if (!magicOk(kind, bytes)) return { text: "", error: "The file content does not match its extension." };
  try {
    if (kind === "txt") {
      return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes).slice(0, 200000) };
    }
    if (kind === "docx") {
      const files = unzipSync(bytes);
      const parts = ["word/document.xml", "word/header1.xml", "word/footer1.xml"]
        .map((p) => files[p])
        .filter(Boolean) as Uint8Array[];
      if (!parts.length) return { text: "", error: "The document could not be read." };
      const xml = parts.map((p) => strFromU8(p)).join("\n");
      const text = xml
        .replace(/<\/w:p>/g, "\n")
        .replace(/<[^>]+>/g, " ")
        .replace(/&amp;/g, "&")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/[ \t]+/g, " ")
        .trim();
      return { text: text.slice(0, 200000) };
    }
    const { extractText: pdfExtract, getDocumentProxy } = await import("unpdf");
    const doc = await getDocumentProxy(bytes);
    const { text } = await pdfExtract(doc, { mergePages: true });
    return { text: String(text).slice(0, 200000) };
  } catch (e) {
    console.error("extraction failed", e instanceof Error ? e.message : "unknown");
    return { text: "", error: "The file appears to be corrupted or could not be read." };
  }
}