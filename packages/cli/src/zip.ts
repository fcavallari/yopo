// Inspect ZIP metadata only. Never decompress or open the contained sample.
export function isEncryptedAesZip(bytes: Uint8Array): boolean {
  const data = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (data.length < 98 || data.readUInt32LE(0) !== 0x04034b50) return false;
  const minimumEnd = Math.max(0, data.length - 65_557);
  let end = -1;
  for (let offset = data.length - 22; offset >= minimumEnd; offset--) {
    if (data.readUInt32LE(offset) === 0x06054b50 && offset + 22 + data.readUInt16LE(offset + 20) === data.length) {
      end = offset; break;
    }
  }
  if (end < 0) return false;
  if (data.readUInt16LE(end + 4) !== 0 || data.readUInt16LE(end + 6) !== 0) return false;
  const entries = data.readUInt16LE(end + 10);
  if (entries === 0 || entries !== data.readUInt16LE(end + 8)) return false;
  const centralSize = data.readUInt32LE(end + 12);
  const centralStart = data.readUInt32LE(end + 16);
  if (centralStart + centralSize !== end) return false;
  let at = centralStart;
  for (let index = 0; index < entries; index++) {
    if (at + 46 > end || data.readUInt32LE(at) !== 0x02014b50) return false;
    const flags = data.readUInt16LE(at + 8);
    const method = data.readUInt16LE(at + 10);
    const compressedSize = data.readUInt32LE(at + 20);
    const nameLength = data.readUInt16LE(at + 28);
    const extraLength = data.readUInt16LE(at + 30);
    const commentLength = data.readUInt16LE(at + 32);
    const localOffset = data.readUInt32LE(at + 42);
    const extraStart = at + 46 + nameLength;
    const next = extraStart + extraLength + commentLength;
    if (!(flags & 1) || method !== 99 || next > end || !hasAes128Extra(data, extraStart, extraLength)) return false;
    if (localOffset + 30 > centralStart || data.readUInt32LE(localOffset) !== 0x04034b50) return false;
    if (data.readUInt16LE(localOffset + 6) !== flags || data.readUInt16LE(localOffset + 8) !== method) return false;
    const localNameLength = data.readUInt16LE(localOffset + 26);
    if (localNameLength !== nameLength || !data.subarray(localOffset + 30, localOffset + 30 + nameLength).equals(data.subarray(at + 46, at + 46 + nameLength))) return false;
    const localExtraStart = localOffset + 30 + localNameLength;
    const localExtraLength = data.readUInt16LE(localOffset + 28);
    const payloadStart = localExtraStart + localExtraLength;
    if (payloadStart + compressedSize > centralStart || compressedSize < 20 || !hasAes128Extra(data, localExtraStart, localExtraLength)) return false;
    at = next;
  }
  return at === end;
}

function hasAes128Extra(data: Buffer, start: number, length: number): boolean {
  const end = start + length;
  if (end > data.length) return false;
  for (let offset = start; offset + 4 <= end;) {
    const id = data.readUInt16LE(offset);
    const size = data.readUInt16LE(offset + 2);
    offset += 4;
    if (offset + size > end) return false;
    if (id === 0x9901 && size === 7 && [1, 2].includes(data.readUInt16LE(offset)) && data.toString("ascii", offset + 2, offset + 4) === "AE" && data[offset + 4] === 1) return true;
    offset += size;
  }
  return false;
}
