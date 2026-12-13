import type { SourcePosition, SourceSpan } from "./types.js";

export function createSpanLocator(text: string): (start: number, end: number) => SourceSpan {
  const lineStarts = [0];
  for (let index = 0; index < text.length; index++) if (text[index] === "\n") lineStarts.push(index + 1);
  const position = (offset: number): SourcePosition => {
    let low = 0;
    let high = lineStarts.length;
    while (low + 1 < high) {
      const middle = (low + high) >>> 1;
      if (lineStarts[middle] <= offset) low = middle;
      else high = middle;
    }
    return { offset, line: low + 1, column: offset - lineStarts[low] + 1 };
  };
  return (start, end) => ({ start: position(start), end: position(end) });
}
