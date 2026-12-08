import { encode } from 'cborg';
import { describe, expect, it } from 'vitest';
import { nativeScriptHash } from '../src/hash.js';
import { concatBytes, hexToBytes } from '../src/hex.js';
import { decodePayload } from '../src/payload.js';
import { buildPayload, buildPayloadRaw, chunk64, ev, hashOf, K, kb, local, nOfK, ref, scriptBytes, sig, T } from './helpers.js';

const ctrl = nOfK(1, sig(K(1)), sig(K(2)));
const other = nOfK(1, sig(K(3)));
const create = ev.create(0, hashOf(ctrl), null);

describe('anchor URL chunks', () => {
  it('concatenates chunks unchanged, keeping a U+FEFF at a chunk start', () => {
    const e = [0, 0, hexToBytes(K(1)), [['https://example.org/', '\uFEFFprofile.json'], new Uint8Array(32)]];
    const d = decodePayload(buildPayload([e]));
    const ev0 = d?.events[0];
    expect(ev0?.ok && ev0.event.tag === 'create' ? ev0.event.profile?.url : null).toBe('https://example.org/\uFEFFprofile.json');
  });
});

describe('decodePayload layer 1', () => {
  it('rejects wrong version, missing or empty events and non maps', () => {
    expect(decodePayload(buildPayload([create], [], 2))).toBeNull();
    expect(decodePayload(encode(new Map([[0, 1]])))).toBeNull();
    expect(decodePayload(encode(new Map<number, unknown>([[0, 1], [1, []]])))).toBeNull();
    expect(decodePayload(encode([1, 2]))).toBeNull();
  });
  it('ignores unknown payload keys', () => {
    const m = new Map<number, unknown>([[0, 1], [1, [create]], [9, 'x']]);
    expect(decodePayload(encode(m))?.events[0]?.ok).toBe(true);
  });
  it('rejects a payload with a duplicate payload map key', () => {
    const dup = concatBytes([hexToBytes('a3'), encode(0), encode(1), encode(1), encode([create]), encode(1), encode([create])]);
    expect(decodePayload(dup)).toBeNull();
    // An unknown key twice is a duplicate as well, also in non-minimal form.
    const dupUnknown = concatBytes([hexToBytes('a4'), encode(0), encode(1), encode(1), encode([create]), encode(9), encode(1), hexToBytes('1809'), encode(2)]);
    expect(decodePayload(dupUnknown)).toBeNull();
  });
  it('treats a tag where the events array belongs as a layer 1 shape error', () => {
    const tagged = concatBytes([hexToBytes('a2'), encode(0), encode(1), encode(1), hexToBytes('c1'), encode([create])]);
    expect(decodePayload(tagged)).toBeNull();
  });
  it('ignores a deep value under an unknown key without inspecting it', () => {
    const deep = new Uint8Array(3000).fill(0x81);
    deep[2999] = 0x80;
    const p = decodePayload(concatBytes([hexToBytes('a3'), encode(0), encode(1), encode(1), encode([create]), encode(9), deep]));
    expect(p?.events.map((e) => e.ok)).toEqual([true]);
  });
  it('ignores tags, duplicate keys and text keys inside unknown keys', () => {
    const inner = concatBytes([hexToBytes('a2'), encode(1), hexToBytes('c1'), encode(5), encode(1), encode(6)]);
    const p = decodePayload(concatBytes([hexToBytes('a4'), encode(0), encode(1), encode(1), encode([create]), encode(9), inner, encode('x'), encode(1)]));
    expect(p?.events.map((e) => e.ok)).toEqual([true]);
  });
  it('rejects trailing bytes and malformed CBOR', () => {
    expect(decodePayload(concatBytes([buildPayload([create]), hexToBytes('00')]))).toBeNull();
    expect(decodePayload(buildPayload([create]).subarray(0, 10))).toBeNull();
  });
});

describe('decodePayload layer 2', () => {
  it('hashes scripts across arbitrary chunk boundaries', () => {
    const bytes = scriptBytes(ctrl);
    const chunks = [bytes.subarray(0, 3), bytes.subarray(3, 40), bytes.subarray(40)];
    const p = decodePayload(buildPayloadRaw([create], [chunks]));
    expect(p?.scripts.map((s) => s.hash)).toEqual([nativeScriptHash(concatBytes(chunks))]);
    expect(p?.scripts[0]?.hash).toBe(hashOf(ctrl));
  });
  it('keeps every entry when all of them are valid', () => {
    const entries = [chunk64(scriptBytes(ctrl)), chunk64(scriptBytes(other))];
    expect(decodePayload(buildPayloadRaw([create], entries))?.scripts.map((s) => s.hash)).toEqual([hashOf(ctrl), hashOf(other)]);
  });
  it('rejects the whole payload for one junk entry', () => {
    for (const junk of [['text'], [new Uint8Array([0xff])], [new Uint8Array(65)], [], [new Uint8Array(0)]]) {
      expect(decodePayload(buildPayloadRaw([create], [chunk64(scriptBytes(ctrl)), junk]))).toBeNull();
    }
  });
  it('rejects the whole payload when key 2 is not a non-empty array', () => {
    expect(decodePayload(encode(new Map<number, unknown>([[0, 1], [1, [create]], [2, 5]])))).toBeNull();
    expect(decodePayload(encode(new Map<number, unknown>([[0, 1], [1, [create]], [2, []]])))).toBeNull();
  });
});

describe('decodePayload layer 3', () => {
  it('decodes every event form', () => {
    const p = decodePayload(
      buildPayload([
        ev.create(1, K(1), K(2), { url: 'https://x.test/g.json', hash: T(9) }),
        ev.update(ref(T(1), 0), 3, new Map<number, unknown>([[0, new Uint8Array(28).fill(7)]])),
        ev.dissolve(ref(T(1), 0), 4),
        ev.join(local(0), 'key', K(5)),
        ev.approve(ref(T(2), 1)),
        ev.leave(local(3)),
        ev.remove(ref(T(2), 1)),
      ]),
    );
    expect(p?.events.map((e) => (e.ok ? e.event.tag : e.reason))).toEqual(['create', 'update', 'dissolve', 'join', 'approve', 'leave', 'remove']);
    expect(p?.events[0]).toEqual({
      ok: true,
      event: { tag: 'create', mode: 'permissioned', control: K(1), admission: K(2), profile: { url: 'https://x.test/g.json', dataHash: T(9) } },
    });
    expect(p?.events[3]).toEqual({ ok: true, event: { tag: 'join', group: { local: 0 }, member: { kind: 'key', hash: K(5) } } });
  });
  it('decodes a resign and rejects the payload for one of the wrong shape', () => {
    const p = decodePayload(buildPayload([ev.resign(local(0), K(5))]));
    expect(p?.events[0]).toEqual({ ok: true, event: { tag: 'resign', group: { local: 0 }, key: K(5) } });
    for (const bad of [[7, [0]], [7, [0], new Uint8Array(27)], [7, [0], kb(K(5)), 0]]) {
      expect(decodePayload(buildPayload([ev.resign(local(0), K(5)), bad]))).toBeNull();
    }
  });
  it('rejects the whole payload for one malformed event between valid ones', () => {
    expect(decodePayload(buildPayload([create, [3, 'junk'], ev.leave(ref(T(1), 0))]))).toBeNull();
  });
  it('rejects mode and admission mismatches, wrong lengths, unknown tags and numbers as text', () => {
    for (const bad of [
      [0, 0, new Uint8Array(28), new Uint8Array(28)],
      [0, 1, new Uint8Array(28), []],
      [0, 2, new Uint8Array(28), []],
      [3, [new Uint8Array(31), 0], [0, new Uint8Array(28)]],
      [9, 1],
      'not an array',
      [2, ref(T(1), 0), '0'],
    ]) {
      expect(decodePayload(buildPayload([create, bad]))).toBeNull();
    }
  });
  it('rejects the payload when an update map repeats a key', () => {
    const h = encode(new Uint8Array(28).fill(7));
    const dupMap = concatBytes([hexToBytes('a2'), encode(0), h, encode(0), h]);
    const dupUpdate = concatBytes([hexToBytes('84'), encode(1), encode(ref(T(1), 0)), encode(0), dupMap]);
    const events = concatBytes([hexToBytes('83'), encode(create), dupUpdate, encode(ev.update(ref(T(1), 0), 0, new Map()))]);
    expect(decodePayload(concatBytes([hexToBytes('a2'), encode(0), encode(1), encode(1), events]))).toBeNull();
  });
  it('rejects the payload when a url chunk is not valid UTF-8', () => {
    const badText = hexToBytes('62c328'); // text of 2 bytes, 0xc3 0x28 is not UTF-8
    const anchor = concatBytes([hexToBytes('82'), hexToBytes('81'), badText, encode(new Uint8Array(32))]);
    const badCreate = concatBytes([hexToBytes('84'), encode(0), encode(0), encode(new Uint8Array(28)), anchor]);
    const events = concatBytes([hexToBytes('82'), badCreate, encode(create)]);
    expect(decodePayload(concatBytes([hexToBytes('a2'), encode(0), encode(1), encode(1), events]))).toBeNull();
  });
  it('rejects floats, tags and indefinite byte strings at interpreted positions', () => {
    const tagged = concatBytes([hexToBytes('82'), encode(5), hexToBytes('c1'), encode([0])]);
    const float = concatBytes([hexToBytes('83'), encode(2), encode(ref(T(1), 0)), hexToBytes('f93c00')]); // seq 1.0
    const indef = concatBytes([hexToBytes('83'), encode(3), encode(local(0)), hexToBytes('8200'), hexToBytes('5f'), encode(new Uint8Array(28)), hexToBytes('ff')]);
    for (const bad of [tagged, float, indef]) {
      const events = concatBytes([hexToBytes('82'), encode(create), bad]);
      expect(decodePayload(concatBytes([hexToBytes('a2'), encode(0), encode(1), encode(1), events]))).toBeNull();
    }
  });
  it('accepts indefinite arrays and maps', () => {
    const events = concatBytes([hexToBytes('9f'), encode(create), hexToBytes('ff')]);
    const p = decodePayload(concatBytes([hexToBytes('bf'), encode(0), encode(1), encode(1), events, hexToBytes('ff')]));
    expect(p?.events.map((e) => e.ok)).toEqual([true]);
  });
  it('rejects an update map with an unknown key', () => {
    expect(decodePayload(buildPayload([ev.update(ref(T(1), 0), 0, new Map<number, unknown>([[7, 1]]))]))).toBeNull();
  });
  it('accepts bigint seq and rejects negative values', () => {
    const big = new Map<number, unknown>([[0, 1], [1, [[2, ref(T(1), 0), 2n ** 64n - 1n]]]]);
    expect(decodePayload(encode(big))?.events[0]).toEqual({ ok: true, event: { tag: 'dissolve', group: { txHash: T(1), index: 0 }, seq: 2n ** 64n - 1n } });
    const neg = new Map<number, unknown>([[0, 1], [1, [[2, ref(T(1), 0), -1]]]]);
    expect(decodePayload(encode(neg))).toBeNull();
  });
  it('joins url chunks and rejects empty chunks and chunks over 64 bytes', () => {
    const ok = decodePayload(buildPayload([[0, 0, new Uint8Array(28), [['https://x.test/', 'g.json'], new Uint8Array(32)]]]));
    const first = ok?.events[0];
    expect(first?.ok && first.event.tag === 'create' ? first.event.profile?.url : null).toBe('https://x.test/g.json');
    expect(decodePayload(buildPayload([[0, 0, new Uint8Array(28), [['a'.repeat(65)], new Uint8Array(32)]]]))).toBeNull();
    expect(decodePayload(buildPayload([[0, 0, new Uint8Array(28), [['https://x.test/', '', 'g.json'], new Uint8Array(32)]]]))).toBeNull();
  });
  it('accepts a url of exactly 128 bytes and rejects one of 129', () => {
    const url = (n: number): string[] => ['a'.repeat(64), 'b'.repeat(n - 64)];
    const at = decodePayload(buildPayload([[0, 0, new Uint8Array(28), [url(128), new Uint8Array(32)]]]));
    expect(at?.events[0]?.ok).toBe(true);
    expect(decodePayload(buildPayload([[0, 0, new Uint8Array(28), [url(129), new Uint8Array(32)]]]))).toBeNull();
    // The limit counts UTF-8 bytes, so 43 three-byte characters exceed it.
    expect(decodePayload(buildPayload([[0, 0, new Uint8Array(28), [['\u20ac'.repeat(21), '\u20ac'.repeat(21), '\u20ac'], new Uint8Array(32)]]]))).toBeNull();
  });
});
