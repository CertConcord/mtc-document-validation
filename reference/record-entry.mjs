// The end of the first top-level JSON object, found by a JSON tokenizer
// (strings, escapes and nesting), or -1. A complete object followed by more
// bytes is not itself JSON, so this end is unique.
export function jsonObjectEnd(bytes) {
  if (bytes[0] !== 0x7b) return -1;
  let depth = 0, inString = false;
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (inString) {
      if (c === 0x5c) i++;
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    else if (c === 0x7b || c === 0x5b) depth++;
    else if (c === 0x7d || c === 0x5d) { if (--depth === 0) return i + 1; }
  }
  return -1;
}
