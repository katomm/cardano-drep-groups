import { encode } from 'cborg';
import { concatBytes, hexToBytes } from '../src/hex.js';
import type { ChainInput } from '../src/types.js';
import {
  after, allOf, anyOf, before, buildPayload, buildPayloadRaw, chunk64, ev, hashOf, K, kb, keyCred, local,
  nOfK, ref, regIn, scriptBytes, scriptCred, scriptRefOf, sig, T, txIn, unregIn,
} from '../test/helpers.js';

export interface GroupExpect {
  id: string; status: string; seq: string; mode: string; control: string; admission: string | null;
  profileUrl: string | null; profileHash: string | null; resignedControl: string[]; resignedAdmission: string[];
}
export interface InstanceExpect { joinId: string; group: string; member: string; state: string; reason: string | null }
export interface VerdictExpect { ref: string; valid: boolean; reason: string | null }
export interface VectorDef {
  name: string;
  inputs: ChainInput[];
  expect: { groups: GroupExpect[]; instances: InstanceExpect[]; verdicts: VerdictExpect[] };
}

const ctrl = nOfK(2, sig(K(1)), sig(K(2)), sig(K(3)));
const adm = nOfK(1, sig(K(1)), sig(K(2)));
const C = hashOf(ctrl);
const A = hashOf(adm);
const ALL = [K(1), K(2), K(3)];
const M = K(0x50);
const reg = regIn(keyCred(M), T(0x40), 5);

const G = (tx: string, o: Partial<GroupExpect> = {}): GroupExpect => ({
  id: `${tx}#0`, status: 'active', seq: '0', mode: 'open', control: C, admission: null, profileUrl: null, profileHash: null,
  resignedControl: [], resignedAdmission: [], ...o,
});
const I = (tx: string, state: string, reason: string | null = null, o: { index?: number; group?: string; member?: string } = {}): InstanceExpect => ({
  joinId: `${tx}#${o.index ?? 0}`, group: o.group ?? `${T(1)}#0`, member: o.member ?? `key:${M}`, state, reason,
});
const V = (tx: string, valid: boolean, reason: string | null = null, index = 0): VerdictExpect => ({ ref: `${tx}#${index}`, valid, reason });

const openCreate = (rs = ALL, hash = T(1), h = 10) => txIn({ hash, h, payload: buildPayload([ev.create(0, C, null)], [ctrl]), rs });
const permCreate = txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(1, C, A)], [ctrl, adm]), rs: ALL });
const join = (hash: string, h: number, member = M, i = 0) => txIn({ hash, h, i, payload: buildPayload([ev.join(ref(T(1), 0), 'key', member)]), rs: [member] });
const act = (kind: 'approve' | 'leave' | 'remove', joinTx: string, hash: string, h: number, rs: string[]) =>
  txIn({ hash, h, payload: buildPayload([ev[kind](ref(joinTx, 0))]), rs });
const update = (hash: string, h: number, seq: number, changes: Map<number, unknown>, rs: string[], scripts: unknown[][] = []) =>
  txIn({ hash, h, payload: buildPayload([ev.update(ref(T(1), 0), seq, changes)], scripts), rs });
const dissolve = (hash: string, h: number, seq: number, rs: string[]) => txIn({ hash, h, payload: buildPayload([ev.dissolve(ref(T(1), 0), seq)]), rs });

const newCtrl = nOfK(1, sig(K(4)));
const ms = allOf(sig(K(0x60)), sig(K(0x61)));
const ms2 = allOf(sig(K(0x62)));
const lockA = allOf(sig(K(1)), after(100));
const lockB = allOf(sig(K(1)), before(100));
const negN = [3, -1, []];
const createWith = (hash: string, h: number, script: unknown[], rs: string[], extra: Partial<{ ib: bigint; ih: bigint }> = {}) =>
  txIn({ hash, h, payload: buildPayload([ev.create(0, hashOf(script), null)], [script]), rs, ...extra });
const dupKeyPayload = concatBytes([
  hexToBytes('a4'), encode(0), encode(1), encode(1), encode([ev.create(0, C, null)]),
  encode(2), encode([chunk64(scriptBytes(ctrl))]), encode(1), encode([ev.create(0, C, null)]),
]);
const retireChain = [reg, openCreate(), join(T(2), 11)];

// Payload map {0: 1, 1: events, ...extra} built by hand, for bytes that
// encoders refuse (duplicate keys) or cannot produce (very deep nesting).
const rawPayload = (events: Uint8Array, extra: Uint8Array[] = [], pairs = 2 + extra.length / 2): Uint8Array =>
  concatBytes([new Uint8Array([0xa0 + pairs]), encode(0), encode(1), encode(1), events, ...extra]);
const rawArray = (items: Uint8Array[]): Uint8Array => concatBytes([new Uint8Array([0x80 + items.length]), ...items]);
const deepValue = (() => {
  const d = new Uint8Array(3000).fill(0x81); // 3000 nested arrays
  d[2999] = 0x80;
  return d;
})();
const scriptsEntry = [encode(2), encode([chunk64(scriptBytes(ctrl))])];
const dupUpdateMap = concatBytes([hexToBytes('a2'), encode(0), encode(kb(C)), encode(0), encode(kb(C))]);

// Limit cases: updates with consecutive seq values, filler scripts that only
// fill key 2, and scripts at and just over the node and depth limits.
const manyUpdates = (n: number): unknown[][] => Array.from({ length: n }, (_, i) => ev.update(local(0), i, new Map()));
const fillerScripts = (n: number): unknown[][] => Array.from({ length: n }, (_, i) => sig(K(0x80 + i)));
// Every key listed in a new policy must sign (consent rule), so the signers are all leaf keys.
const leafKeys = (n: number): string[] => Array.from({ length: n }, (_, i) => K(0x90 + i));
const nodes64 = anyOf(...leafKeys(63).map(sig));
const nodes65 = anyOf(...leafKeys(64).map(sig));
const depth8 = [1, 2, 3, 4, 5, 6, 7].reduce((x) => allOf(x), sig(K(1)));
const depth9 = [1, 2, 3, 4, 5, 6, 7, 8].reduce((x) => allOf(x), sig(K(1)));

// Review round rules: consent per role, signature-free policies, resign, reference scripts.
const admK4 = nOfK(1, sig(K(1)), sig(K(4)));
const ctrlK4 = nOfK(2, sig(K(1)), sig(K(2)), sig(K(4)));
const lockC = anyOf(sig(K(1)), after(100));
// The check overestimates on purpose: a script only conflicting time locks could satisfy counts as signature-free.
const lockD = allOf(after(10), before(5));
const adm3 = nOfK(1, sig(K(1)), sig(K(3)));
const adm2 = nOfK(1, sig(K(2)), sig(K(4)));
const GP = (tx: string, o: Partial<GroupExpect> = {}): GroupExpect => G(tx, { mode: 'permissioned', admission: A, ...o });
const permCreateAt = (hash: string, h: number) => txIn({ hash, h, payload: buildPayload([ev.create(1, C, A)], [ctrl, adm]), rs: ALL });
const resignTx = (hash: string, h: number, key: string, rs: string[], group = T(1)) =>
  txIn({ hash, h, payload: buildPayload([ev.resign(ref(group, 0), key)]), rs });
const updateOn = (group: string, hash: string, h: number, seq: number, changes: Map<number, unknown>, rs: string[], scripts: unknown[][] = []) =>
  txIn({ hash, h, payload: buildPayload([ev.update(ref(group, 0), seq, changes)], scripts), rs });
const moveGroup = (rs: string[]) => [
  txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(1, C, hashOf(admK4))], [ctrl, admK4]), rs: [...ALL, K(4)] }),
  updateOn(T(1), T(2), 11, 0, new Map([[0, kb(hashOf(ctrlK4))]]), rs, [ctrlK4]),
];
const msRef = hashOf(ms);
const refMemberJoin = txIn({ hash: T(2), h: 11, payload: buildPayload([ev.join(ref(T(1), 0), 'script', msRef)]), wk: [K(0x60), K(0x61)] });

export const VECTORS: VectorDef[] = [
  {
    name: 'open group: create, join, leave',
    inputs: [reg, openCreate(), join(T(2), 11), act('leave', T(2), T(3), 12, [M])],
    expect: { groups: [G(T(1))], instances: [I(T(2), 'closed', 'left')], verdicts: [V(T(1), true), V(T(2), true), V(T(3), true)] },
  },
  {
    name: 'permissioned group: pending, approve, remove',
    inputs: [reg, permCreate, join(T(2), 11), act('approve', T(2), T(3), 12, [K(2)]), act('remove', T(2), T(4), 13, [K(1)])],
    expect: {
      groups: [G(T(1), { mode: 'permissioned', admission: A })],
      instances: [I(T(2), 'closed', 'removed')],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), true), V(T(4), true)],
    },
  },
  {
    name: 'permissioned group: a request removed before approval is rejected',
    inputs: [reg, permCreate, join(T(2), 11), act('remove', T(2), T(3), 12, [K(2)])],
    expect: {
      groups: [G(T(1), { mode: 'permissioned', admission: A })],
      instances: [I(T(2), 'closed', 'rejected')],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), true)],
    },
  },
  {
    name: 'create needs every listed key, a group that was never created cannot be joined',
    inputs: [reg, openCreate([K(1), K(2)]), join(T(2), 11)],
    expect: { groups: [], instances: [], verdicts: [V(T(1), false, 'listed key did not sign explicitly'), V(T(2), false, 'unknown group')] },
  },
  {
    name: 'create below the threshold',
    inputs: [openCreate([K(1)])],
    expect: { groups: [], instances: [], verdicts: [V(T(1), false, 'control policy not satisfied')] },
  },
  {
    name: 'policy published after first use stays invalid',
    inputs: [
      txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(0, C, null)]), rs: ALL }),
      update(T(2), 11, 0, new Map(), ALL, [ctrl]),
    ],
    expect: { groups: [], instances: [], verdicts: [V(T(1), false, 'control policy unresolved'), V(T(2), false, 'unknown group')] },
  },
  {
    name: 'founder joins through a local ref, local refs to the same or a later index fail',
    inputs: [reg, txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(0, C, null), ev.join(local(0), 'key', M), ev.leave(local(2)), ev.leave(local(5))], [ctrl]), rs: [...ALL, M] })],
    expect: {
      groups: [G(T(1))],
      instances: [I(T(1), 'active', null, { index: 1 })],
      verdicts: [
        V(T(1), true, null, 0), V(T(1), true, null, 1),
        V(T(1), false, 'local reference must point to an earlier event', 2),
        V(T(1), false, 'local reference must point to an earlier event', 3),
      ],
    },
  },
  {
    name: 'empty update bumps seq, a stale seq is rejected',
    inputs: [openCreate(), update(T(2), 11, 0, new Map(), [K(1), K(3)]), dissolve(T(3), 12, 0, [K(1), K(2)])],
    expect: { groups: [G(T(1), { seq: '1' })], instances: [], verdicts: [V(T(1), true), V(T(2), true), V(T(3), false, 'stale seq')] },
  },
  {
    name: 'policy rotation needs consent of the new key, then the old keys lose control',
    inputs: [
      openCreate(),
      update(T(2), 11, 0, new Map([[0, kb(hashOf(newCtrl))]]), [K(1), K(2)], [newCtrl]),
      update(T(3), 12, 0, new Map([[0, kb(hashOf(newCtrl))]]), [K(1), K(2), K(4)]),
      update(T(4), 13, 1, new Map(), [K(1), K(2)]),
      update(T(5), 14, 1, new Map(), [K(4)]),
    ],
    expect: {
      groups: [G(T(1), { seq: '2', control: hashOf(newCtrl) })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), false, 'key new to its role did not sign explicitly'), V(T(3), true), V(T(4), false, 'control policy not satisfied'), V(T(5), true)],
    },
  },
  {
    name: 'certificates apply before events of the same transaction',
    inputs: [regIn(keyCred(K(0x51)), T(0x45), 6), openCreate(), regIn(keyCred(M), T(2), 11), join(T(2), 11), unregIn(keyCred(K(0x51)), T(3), 12), join(T(3), 12, K(0x51))],
    expect: { groups: [G(T(1))], instances: [I(T(2), 'active')], verdicts: [V(T(1), true), V(T(2), true), V(T(3), false, 'not a registered DRep')] },
  },
  {
    name: 'retirement closes for good, rejoin opens a new instance',
    inputs: [...retireChain, unregIn(keyCred(M), T(0x41), 12), regIn(keyCred(M), T(0x42), 13), join(T(3), 14)],
    expect: {
      groups: [G(T(1))],
      instances: [I(T(2), 'closed', 'retired'), I(T(3), 'active')],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), true)],
    },
  },
  {
    name: 'rollback: the same chain with the retirement rolled back',
    inputs: [...retireChain],
    expect: { groups: [G(T(1))], instances: [I(T(2), 'active')], verdicts: [V(T(1), true), V(T(2), true)] },
  },
  {
    name: 'retire, re-register and join inside one block',
    inputs: [reg, openCreate(), unregIn(keyCred(M), T(0x41), 20, 0), regIn(keyCred(M), T(0x42), 20, 1), join(T(2), 20, M, 2)],
    expect: { groups: [G(T(1))], instances: [I(T(2), 'active')], verdicts: [V(T(1), true), V(T(2), true)] },
  },
  {
    name: 'members: key only as witness rejected, script resolved from registration, script unresolved',
    inputs: [
      reg,
      regIn(scriptCred(hashOf(ms)), T(0x43), 6, 0, [scriptBytes(ms)]),
      regIn(scriptCred(hashOf(ms2)), T(0x44), 7),
      openCreate(),
      txIn({ hash: T(2), h: 11, payload: buildPayload([ev.join(ref(T(1), 0), 'key', M)]), wk: [M] }),
      txIn({ hash: T(3), h: 12, payload: buildPayload([ev.join(ref(T(1), 0), 'script', hashOf(ms))]), wk: [K(0x60), K(0x61)] }),
      txIn({ hash: T(4), h: 13, payload: buildPayload([ev.join(ref(T(1), 0), 'script', hashOf(ms2))]), wk: [K(0x62)] }),
    ],
    expect: {
      groups: [G(T(1))],
      instances: [I(T(3), 'active', null, { member: `script:${hashOf(ms)}` })],
      verdicts: [V(T(1), true), V(T(2), false, 'member key not in required_signers'), V(T(3), true), V(T(4), false, 'member script unresolved')],
    },
  },
  {
    name: 'leave, approve after leave, rejoin, dissolve closes, leave after dissolve',
    inputs: [
      reg, permCreate, join(T(2), 11), act('leave', T(2), T(3), 12, [M]), act('approve', T(2), T(4), 13, [K(1)]),
      join(T(5), 14), dissolve(T(6), 15, 0, [K(1), K(2)]), act('leave', T(5), T(7), 16, [M]),
    ],
    expect: {
      groups: [G(T(1), { mode: 'permissioned', admission: A, status: 'dissolved' })],
      instances: [I(T(2), 'closed', 'left'), I(T(5), 'closed', 'dissolved')],
      verdicts: [
        V(T(1), true), V(T(2), true), V(T(3), true), V(T(4), false, 'join is not pending'),
        V(T(5), true), V(T(6), true), V(T(7), false, 'join is not open'),
      ],
    },
  },
  {
    name: 'remove is not possible in an open group',
    inputs: [reg, openCreate(), join(T(2), 11), act('remove', T(2), T(3), 12, ALL)],
    expect: { groups: [G(T(1))], instances: [I(T(2), 'active')], verdicts: [V(T(1), true), V(T(2), true), V(T(3), false, 'open group has no remove')] },
  },
  {
    name: 'consent by witness only',
    inputs: [txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(0, C, null)], [ctrl]), wk: ALL })],
    expect: { groups: [], instances: [], verdicts: [V(T(1), false, 'listed key did not sign explicitly')] },
  },
  {
    name: 'script forms: all [], any [], n_of_k 0, n above k, negative n',
    inputs: [
      createWith(T(1), 10, allOf(), []),
      createWith(T(2), 11, anyOf(), [K(1)]),
      createWith(T(3), 12, nOfK(0), []),
      createWith(T(4), 13, nOfK(3, sig(K(1)), sig(K(2))), [K(1), K(2)]),
      createWith(T(5), 14, negN, []),
    ],
    expect: {
      groups: [],
      instances: [],
      verdicts: [
        V(T(1), false, 'control policy needs no signature'),
        V(T(2), false, 'control policy not satisfied'),
        V(T(3), false, 'control policy needs no signature'),
        V(T(4), false, 'control policy not satisfied'),
        V(T(5), false, 'control policy needs no signature'),
      ],
    },
  },
  {
    name: 'time locks with and without interval bounds',
    inputs: [
      createWith(T(1), 10, lockA, [K(1)], { ib: 150n }),
      createWith(T(2), 11, lockA, [K(1)]),
      createWith(T(3), 12, lockB, [K(1)], { ih: 100n }),
      createWith(T(4), 13, lockB, [K(1)]),
    ],
    expect: {
      groups: [G(T(1), { control: hashOf(lockA) }), G(T(3), { control: hashOf(lockB) })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), false, 'control policy not satisfied'), V(T(3), true), V(T(4), false, 'control policy not satisfied')],
    },
  },
  {
    name: 'phase-2-invalid transaction, wrong version and duplicate map key are ignored',
    inputs: [
      txIn({ hash: T(1), h: 10, valid: false, payload: buildPayload([ev.create(0, C, null)], [ctrl]), rs: ALL }),
      txIn({ hash: T(2), h: 11, payload: buildPayload([ev.create(0, C, null)], [ctrl], 2), rs: ALL }),
      txIn({ hash: T(3), h: 12, payload: dupKeyPayload, rs: ALL }),
    ],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'decoding: one malformed event ignores the whole payload, valid events of other payloads count',
    inputs: [
      ...[
        [3, 'junk'],
        [9, 1],
        [0, 0, kb(C), kb(C)],
        ev.update(local(0), 0, new Map<number, unknown>([[7, 1]])),
        [3, [new Uint8Array(31), 0], [0, kb(M)]],
        [2, local(0), '0'],
      ].map((bad, i) => txIn({ hash: T(1 + i), h: 10 + i, rs: ALL, payload: buildPayload([ev.create(0, C, null), bad], [ctrl]) })),
      txIn({ hash: T(7), h: 20, rs: ALL, payload: buildPayload([ev.create(0, C, null), ev.update(local(0), 0, new Map())], [ctrl]) }),
    ],
    expect: {
      groups: [G(T(7), { seq: '1' })],
      instances: [],
      verdicts: [V(T(7), true, null, 0), V(T(7), true, null, 1)],
    },
  },
  {
    name: 'a witness signature next to a required_signers key gives no consent',
    inputs: [txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(0, C, null)], [ctrl]), rs: [K(1)], wk: [K(2), K(3)] })],
    expect: { groups: [], instances: [], verdicts: [V(T(1), false, 'listed key did not sign explicitly')] },
  },
  {
    name: 'an unknown payload key with a deep value is ignored and the events count',
    inputs: [
      reg,
      txIn({ hash: T(1), h: 10, rs: ALL, payload: rawPayload(encode([ev.create(0, C, null)]), [...scriptsEntry, encode(9), deepValue]) }),
      join(T(2), 11),
    ],
    expect: { groups: [G(T(1))], instances: [I(T(2), 'active')], verdicts: [V(T(1), true), V(T(2), true)] },
  },
  {
    name: 'an admission change on an open group is invalid',
    inputs: [openCreate(), update(T(2), 11, 0, new Map([[1, kb(A)]]), ALL, [adm])],
    expect: { groups: [G(T(1))], instances: [], verdicts: [V(T(1), true), V(T(2), false, 'open group has no admission policy')] },
  },
  {
    name: 'a duplicate unknown key in the payload map ignores the whole payload',
    inputs: [
      reg,
      txIn({ hash: T(1), h: 10, rs: ALL, payload: rawPayload(encode([ev.create(0, C, null)]), [...scriptsEntry, encode(9), encode(1), encode(9), encode(2)]) }),
      join(T(2), 11),
    ],
    expect: { groups: [], instances: [], verdicts: [V(T(2), false, 'unknown group')] },
  },
  {
    name: 'a duplicate key in an update map ignores the whole payload',
    inputs: [
      txIn({
        hash: T(1), h: 10, rs: ALL,
        payload: rawPayload(
          rawArray([
            encode(ev.create(0, C, null)),
            concatBytes([hexToBytes('84'), encode(1), encode(local(0)), encode(0), dupUpdateMap]),
            encode(ev.update(local(0), 0, new Map())),
          ]),
          scriptsEntry,
        ),
      }),
    ],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'script list: one junk entry between valid scripts ignores the whole payload',
    inputs: [
      txIn({
        hash: T(1), h: 10, rs: ALL,
        payload: buildPayloadRaw([ev.create(1, C, A)], [chunk64(scriptBytes(adm)), ['text'], chunk64(scriptBytes(ctrl))]),
      }),
      txIn({
        hash: T(2), h: 11, rs: ALL,
        payload: buildPayloadRaw([ev.create(1, C, A)], [chunk64(scriptBytes(adm)), [new Uint8Array(0)], chunk64(scriptBytes(ctrl))]),
      }),
    ],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'a profile anchor URL is concatenated unchanged, a U+FEFF at a chunk start stays',
    inputs: [
      txIn({
        hash: T(1), h: 10, rs: ALL,
        payload: buildPayload([[0, 0, kb(C), [['https://example.org/', '\uFEFFprofile', '.json'], kb(T(0x77))]]], [ctrl]),
      }),
    ],
    expect: {
      groups: [G(T(1), { profileUrl: 'https://example.org/\uFEFFprofile.json', profileHash: T(0x77) })],
      instances: [],
      verdicts: [V(T(1), true)],
    },
  },
  {
    name: 'anchor URL: 128 bytes resolve, 129 bytes or an empty chunk ignore the payload',
    inputs: [
      txIn({ hash: T(1), h: 10, rs: ALL, payload: buildPayload([[0, 0, kb(C), [['a'.repeat(64), 'b'.repeat(64)], kb(T(0x77))]]], [ctrl]) }),
      txIn({ hash: T(2), h: 11, rs: ALL, payload: buildPayload([[0, 0, kb(C), [['a'.repeat(64), 'b'.repeat(65 - 1), 'c'], kb(T(0x77))]]], [ctrl]) }),
      txIn({ hash: T(3), h: 12, rs: ALL, payload: buildPayload([[0, 0, kb(C), [['https://example.org/', '', 'g.json'], kb(T(0x77))]]], [ctrl]) }),
    ],
    expect: {
      groups: [G(T(1), { profileUrl: 'a'.repeat(64) + 'b'.repeat(64), profileHash: T(0x77) })],
      instances: [],
      verdicts: [V(T(1), true)],
    },
  },
  {
    name: 'events limit: exactly 64 events all count',
    inputs: [txIn({ hash: T(1), h: 10, rs: ALL, payload: buildPayload([ev.create(0, C, null), ...manyUpdates(63)], [ctrl]) })],
    expect: {
      groups: [G(T(1), { seq: '63' })],
      instances: [],
      verdicts: Array.from({ length: 64 }, (_, i) => V(T(1), true, null, i)),
    },
  },
  {
    name: 'events limit: 65 events ignore the whole payload',
    inputs: [txIn({ hash: T(1), h: 10, rs: ALL, payload: buildPayload([ev.create(0, C, null), ...manyUpdates(64)], [ctrl]) })],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'script entries: exactly 8 entries are usable',
    inputs: [txIn({ hash: T(1), h: 10, rs: ALL, payload: buildPayload([ev.create(0, C, null)], [ctrl, ...fillerScripts(7)]) })],
    expect: { groups: [G(T(1))], instances: [], verdicts: [V(T(1), true)] },
  },
  {
    name: 'script entries: 9 entries ignore the whole payload',
    inputs: [txIn({ hash: T(1), h: 10, rs: ALL, payload: buildPayload([ev.create(0, C, null)], [ctrl, ...fillerScripts(8)]) })],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'script complexity: a script of exactly 64 nodes and one of exactly depth 8 resolve',
    inputs: [createWith(T(1), 10, nodes64, leafKeys(63)), createWith(T(2), 11, depth8, [K(1)])],
    expect: {
      groups: [G(T(1), { control: hashOf(nodes64) }), G(T(2), { control: hashOf(depth8) })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true)],
    },
  },
  {
    name: 'script complexity: a script of 65 nodes or depth 9 ignores the whole payload',
    inputs: [createWith(T(1), 10, nodes65, leafKeys(64)), createWith(T(2), 11, depth9, [K(1)])],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'duplicate payload keys: 0x09 and 0x1809 are the same unsigned key, the payload is ignored',
    inputs: [
      txIn({ hash: T(1), h: 10, rs: ALL, payload: rawPayload(encode([ev.create(0, C, null)]), [...scriptsEntry, hexToBytes('09'), encode(1), hexToBytes('1809'), encode(2)]) }),
    ],
    expect: { groups: [], instances: [], verdicts: [] },
  },
  {
    name: 'payload keys: negative 0x20 and 0x3800 are different unknown keys, the payload is processed',
    inputs: [
      txIn({ hash: T(1), h: 10, rs: ALL, payload: rawPayload(encode([ev.create(0, C, null)]), [...scriptsEntry, hexToBytes('20'), encode(1), hexToBytes('3800'), encode(2)]) }),
    ],
    expect: { groups: [G(T(1))], instances: [], verdicts: [V(T(1), true)] },
  },
  {
    name: 'indefinite length payload map and event array are accepted',
    inputs: [
      txIn({
        hash: T(1), h: 10, rs: ALL,
        payload: concatBytes([
          hexToBytes('bf'), encode(0), encode(1), encode(1),
          hexToBytes('9f'), encode(ev.create(0, C, null)), concatBytes([hexToBytes('9f'), encode(1), encode(local(0)), encode(0), hexToBytes('a0ff')]), hexToBytes('ff'),
          encode(2), encode([chunk64(scriptBytes(ctrl))]), hexToBytes('ff'),
        ]),
      }),
    ],
    expect: { groups: [G(T(1), { seq: '1' })], instances: [], verdicts: [V(T(1), true, null, 0), V(T(1), true, null, 1)] },
  },
  {
    name: 'admission key moves into control without signing',
    inputs: moveGroup([K(1), K(2)]),
    expect: {
      groups: [GP(T(1), { admission: hashOf(admK4) })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), false, 'key new to its role did not sign explicitly')],
    },
  },
  {
    name: 'admission key moves into control with signing',
    inputs: moveGroup([K(1), K(2), K(4)]),
    expect: {
      groups: [GP(T(1), { seq: '1', control: hashOf(ctrlK4), admission: hashOf(admK4) })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true)],
    },
  },
  {
    name: 'signature-free policies',
    inputs: [
      txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(1, C, hashOf(lockC))], [ctrl, lockC]), rs: ALL }),
      txIn({ hash: T(2), h: 11, payload: buildPayload([ev.create(0, hashOf(lockC), null)], [lockC]), rs: [K(1)] }),
      permCreateAt(T(3), 12),
      updateOn(T(3), T(4), 13, 0, new Map([[0, kb(hashOf(lockC))]]), [K(1), K(2)], [lockC]),
      updateOn(T(3), T(5), 14, 0, new Map([[1, kb(hashOf(lockC))]]), [K(1), K(2)], [lockC]),
      txIn({ hash: T(6), h: 15, payload: buildPayload([ev.create(1, C, hashOf(lockD))], [ctrl, lockD]), rs: ALL }),
    ],
    expect: {
      groups: [GP(T(3))],
      instances: [],
      verdicts: [
        V(T(1), false, 'admission policy needs no signature'),
        V(T(2), false, 'control policy needs no signature'),
        V(T(3), true),
        V(T(4), false, 'control policy needs no signature'),
        V(T(5), false, 'admission policy needs no signature'),
        V(T(6), false, 'admission policy needs no signature'),
      ],
    },
  },
  {
    name: 'resign from a shared policy',
    inputs: [
      reg, permCreate, join(T(2), 11), resignTx(T(3), 12, K(1), [K(1)]),
      act('approve', T(2), T(4), 13, [K(1)]), act('approve', T(2), T(5), 14, [K(2)]),
    ],
    expect: {
      groups: [GP(T(1), { seq: '1', resignedControl: [K(1)], resignedAdmission: [K(1)] })],
      instances: [I(T(2), 'active')],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), true), V(T(4), false, 'admission policy not satisfied'), V(T(5), true)],
    },
  },
  {
    name: 'resign then replace admission only',
    inputs: [
      permCreate, resignTx(T(2), 11, K(1), [K(1)]),
      updateOn(T(1), T(3), 12, 1, new Map([[1, kb(hashOf(adm2))]]), [K(2), K(3), K(4)], [adm2]),
      updateOn(T(1), T(4), 13, 2, new Map(), [K(1), K(2)]),
    ],
    expect: {
      groups: [GP(T(1), { seq: '2', admission: hashOf(adm2), resignedControl: [K(1)], resignedAdmission: [] })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), true), V(T(4), false, 'control policy not satisfied')],
    },
  },
  {
    name: 'resign twice',
    inputs: [permCreate, resignTx(T(2), 11, K(3), [K(3)]), resignTx(T(3), 12, K(3), [K(3)]), resignTx(T(4), 13, K(1), [K(1)])],
    expect: {
      groups: [GP(T(1), { seq: '2', resignedControl: [K(1), K(3)], resignedAdmission: [K(1)] })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), false, 'key not listed in any role'), V(T(4), true)],
    },
  },
  {
    name: 'resign by witness only',
    inputs: [permCreate, txIn({ hash: T(2), h: 11, payload: buildPayload([ev.resign(ref(T(1), 0), K(1))]), wk: [K(1)] })],
    expect: {
      groups: [GP(T(1))],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), false, 'resigning key did not sign explicitly')],
    },
  },
  {
    name: 'resign then dissolve in one transaction',
    inputs: [
      permCreate,
      txIn({ hash: T(2), h: 11, payload: buildPayload([ev.resign(ref(T(1), 0), K(1)), ev.dissolve(ref(T(1), 0), 1)]), rs: [K(1), K(2)] }),
    ],
    expect: {
      groups: [GP(T(1), { seq: '1', resignedControl: [K(1)], resignedAdmission: [K(1)] })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true, null, 0), V(T(2), false, 'control policy not satisfied', 1)],
    },
  },
  {
    name: 'dissolve then resign in one transaction',
    inputs: [
      permCreate,
      txIn({ hash: T(2), h: 11, payload: buildPayload([ev.dissolve(ref(T(1), 0), 0), ev.resign(ref(T(1), 0), K(1))]), rs: [K(1), K(2)] }),
    ],
    expect: {
      groups: [GP(T(1), { status: 'dissolved' })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true, null, 0), V(T(2), false, 'group dissolved', 1)],
    },
  },
  {
    name: 'resign makes a pending update stale',
    inputs: [
      permCreate, resignTx(T(2), 11, K(1), [K(1)]),
      updateOn(T(1), T(3), 12, 0, new Map(), [K(2), K(3)]),
    ],
    expect: {
      groups: [GP(T(1), { seq: '1', resignedControl: [K(1)], resignedAdmission: [K(1)] })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), false, 'stale seq')],
    },
  },
  {
    name: 're-listing a resigned key without its signature',
    inputs: [
      txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(1, A, A)], [adm]), rs: [K(1), K(2)] }),
      resignTx(T(2), 11, K(1), [K(1)]),
      updateOn(T(1), T(3), 12, 1, new Map([[1, kb(hashOf(adm3))]]), [K(2), K(3)], [adm3]),
    ],
    expect: {
      groups: [GP(T(1), { seq: '1', control: A, admission: A, resignedControl: [K(1)], resignedAdmission: [K(1)] })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), false, 'key new to its role did not sign explicitly')],
    },
  },
  {
    name: 're-listing a resigned key with its signature',
    inputs: [
      txIn({ hash: T(1), h: 10, payload: buildPayload([ev.create(1, A, A)], [adm]), rs: [K(1), K(2)] }),
      resignTx(T(2), 11, K(1), [K(1)]),
      updateOn(T(1), T(3), 12, 1, new Map([[1, kb(hashOf(adm3))]]), [K(2), K(1), K(3)], [adm3]),
      resignTx(T(4), 13, K(1), [K(1)]),
    ],
    expect: {
      groups: [GP(T(1), { seq: '3', control: A, admission: hashOf(adm3), resignedControl: [K(1)], resignedAdmission: [K(1)] })],
      instances: [],
      verdicts: [V(T(1), true), V(T(2), true), V(T(3), true), V(T(4), true)],
    },
  },
  {
    name: 'member script from a reference script',
    inputs: [regIn(scriptCred(msRef), T(0x43), 6, 0, undefined, [scriptRefOf(0, scriptBytes(ms))]), openCreate(), refMemberJoin],
    expect: {
      groups: [G(T(1))],
      instances: [I(T(2), 'active', null, { member: `script:${msRef}` })],
      verdicts: [V(T(1), true), V(T(2), true)],
    },
  },
  {
    // Native script content under language 2 on purpose: only the language tag decides, so it must resolve nothing.
    name: 'plutus reference script resolves nothing',
    inputs: [regIn(scriptCred(msRef), T(0x43), 6, 0, undefined, [scriptRefOf(2, scriptBytes(ms))]), openCreate(), refMemberJoin],
    expect: { groups: [G(T(1))], instances: [], verdicts: [V(T(1), true), V(T(2), false, 'member script unresolved')] },
  },
];
