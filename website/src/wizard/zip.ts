// A minimal ZIP writer (entries stored, not compressed): enough for a handful of configuration files

const CRC = Uint32Array.from({length: 256}, (_, n) => {
    for (let k = 0; k < 8; ++k) {
        n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
    }
    return n >>> 0;
});

function crc32(data: Uint8Array): number {
    let c = 0xffffffff;
    for (const b of data) {
        c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
}

// Fields of 2 or 4 bytes, little endian
function record(fields: [number, 2 | 4][]): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(fields.reduce((n, f) => n + f[1], 0));
    const view = new DataView(out.buffer);
    let pos = 0;
    for (const [value, size] of fields) {
        if (size === 2) {
            view.setUint16(pos, value, true);
        } else {
            view.setUint32(pos, value, true);
        }
        pos += size;
    }
    return out;
}

export interface Entry {
    name: string;
    content: string;
    mode: number; // Unix permissions
}

export function zip(entries: Entry[], now = new Date()): Uint8Array<ArrayBuffer>[] {
    const enc = new TextEncoder();
    const time = now.getHours() << 11 | now.getMinutes() << 5 | now.getSeconds() >> 1;
    const date = (now.getFullYear() - 1980) << 9 | (now.getMonth() + 1) << 5 | now.getDate();
    const parts: Uint8Array<ArrayBuffer>[] = [];
    const central: Uint8Array<ArrayBuffer>[] = [];
    let offset = 0;
    for (const e of entries) {
        const name = enc.encode(e.name);
        const data = enc.encode(e.content);
        const common: [number, 2 | 4][] = [[20, 2], [0x0800, 2], [0, 2], [time, 2], [date, 2], [crc32(data), 4],
            [data.length, 4], [data.length, 4], [name.length, 2], [0, 2]];
        const head = record([[0x04034b50, 4], ...common]);
        parts.push(head, name, data);
        // Made by Unix (3), so the permissions in the upper half of the external attributes count
        central.push(record([[0x02014b50, 4], [3 << 8 | 20, 2], ...common, [0, 2], [0, 2], [0, 2],
            [((0o100000 | e.mode) << 16) >>> 0, 4], [offset, 4]]), name);
        offset += head.length + name.length + data.length;
    }
    const size = central.reduce((n, c) => n + c.length, 0);
    return [...parts, ...central, record([[0x06054b50, 4], [0, 2], [0, 2], [entries.length, 2], [entries.length, 2],
        [size, 4], [offset, 4], [0, 2]])];
}
