// The A4 rules of spec Part A over an abstract world. A rule reads state only through
// RuleWorld and returns its writes, so the same rules run over the eager world of
// replay and over a lazy world that projects dissolves and unregs at read time.
import type { CloseReason } from './effective.js';
import { collectKeyHashes, evaluateNativeScript, satisfiableWithoutSignature } from './nativeScript.js';
import type { Pos } from './position.js';
import type { Anchor, Credential, EvalContext, EventRef, GroupEvent, GroupMode, Hex, NativeScript, RefLike } from './types.js';

export interface StoredInstance {
  joinId: EventRef; group: EventRef; member: Credential; mode: GroupMode;
  joinedAt: Pos; approvedAt: Pos | null; closedAt: Pos | null; closeReason: 'left' | 'removed' | 'rejected' | null;
}
export interface GroupVersion {
  id: EventRef; at: Pos; mode: GroupMode; control: Hex; admission: Hex | null; profile: Anchor | null;
  seq: bigint; status: 'active' | 'dissolved'; createdAt: Pos; profileSetAt: Pos | null;
  // Keys that resigned from a role, lowercase hex, deduplicated and ascending. A new
  // version always gets new arrays, so versions never share a mutated one.
  resignedControl: Hex[]; resignedAdmission: Hex[];
}
export interface RuleWorld {
  // First publication at or before at.
  scriptAt(hash: Hex, at: Pos): NativeScript | null;
  // Latest version at or before at.
  groupAt(group: EventRef, at: Pos): GroupVersion | null;
  registeredAt(c: Credential, at: Pos): boolean;
  memberScriptAt(c: Credential, at: Pos): NativeScript | null;
  // Only instances with joinedAt < at, close is the effective close at q = at.
  instanceAt(join: EventRef, at: Pos): { inst: StoredInstance; close: { at: Pos; reason: CloseReason } | null } | null;
  // The latest instance of (group, c) with joinedAt < at, when it has no effective close at q = at.
  openSlotAt(group: EventRef, c: Credential, at: Pos): StoredInstance | null;
}
export type RuleWrite = { kind: 'version'; version: GroupVersion } | { kind: 'instance'; instance: StoredInstance };
export interface RuleResult { reason: string | null; group: EventRef | null; subject: Credential | null; writes: RuleWrite[] }

// Every reason a rule returns for a decodable event. The defensive 'unknown event' is
// left out, decoding already rejects unknown tags.
const REASONS = [
  'control policy unresolved',
  'admission policy unresolved',
  'control policy not satisfied',
  'listed key did not sign explicitly',
  'local reference must point to an earlier event',
  'unknown group',
  'group dissolved',
  'stale seq',
  'new control policy unresolved',
  'open group has no admission policy',
  'new admission policy unresolved',
  'key new to its role did not sign explicitly',
  'member key not in required_signers',
  'member script unresolved',
  'member script not satisfied',
  'not a registered DRep',
  'already a member or applicant',
  'unknown join',
  'join is not open',
  'open group has no remove',
  'open group has no approval',
  'join is not pending',
  'admission policy not satisfied',
  'control policy needs no signature',
  'admission policy needs no signature',
  'key not listed in any role',
  'resigning key did not sign explicitly',
] as const;
type Reason = (typeof REASONS)[number] | 'unknown event';
export const ALL_REASONS: readonly string[] = REASONS;

const fail = (reason: Reason, group: EventRef | null = null, subject: Credential | null = null): RuleResult =>
  ({ reason, group, subject, writes: [] });
const ok = (group: EventRef | null, subject: Credential | null, write: RuleWrite): RuleResult =>
  ({ reason: null, group, subject, writes: [write] });

// A local ref resolves within the tx and only to an earlier event, an explicit ref is taken as is.
export function resolve(r: RefLike, self: EventRef): EventRef | null {
  if ('local' in r) return r.local < self.index ? { txHash: self.txHash, index: r.local } : null;
  return r;
}

// A role's policy, where the sig of a key that resigned from the role is false.
function policy(w: RuleWorld, hash: Hex | null, ctx: EvalContext, at: Pos, resigned: readonly Hex[]): boolean {
  const s = hash ? w.scriptAt(hash, at) : null;
  if (s === null) return false;
  const signers = resigned.length === 0 ? ctx.signers : new Set([...ctx.signers].filter((k) => !resigned.includes(k)));
  return evaluateNativeScript(s, { ...ctx, signers });
}

// A resolved policy that could be satisfied by nobody signing. Unresolved or absent ones are not.
function needsNoSignature(w: RuleWorld, hash: Hex | null | undefined, at: Pos): boolean {
  const s = hash ? w.scriptAt(hash, at) : null;
  return s !== null && satisfiableWithoutSignature(s);
}

function keysOf(w: RuleWorld, at: Pos, ...hashes: Array<Hex | null | undefined>): Hex[] {
  const out: Hex[] = [];
  for (const h of hashes) {
    const s = h ? w.scriptAt(h, at) : null;
    if (s) for (const k of collectKeyHashes(s)) if (!out.includes(k)) out.push(k);
  }
  return out;
}

// Keys listed by the new policy of a role that its current policy does not list. A key
// that resigned from the role counts as not listed. A role without a new policy has none.
function newToRole(w: RuleWorld, at: Pos, next: Hex | undefined, current: Hex | null, resigned: readonly Hex[]): Hex[] {
  if (next === undefined) return [];
  const listed = new Set(keysOf(w, at, current).filter((k) => !resigned.includes(k)));
  return keysOf(w, at, next).filter((k) => !listed.has(k));
}

const withKey = (keys: readonly Hex[], k: Hex): Hex[] => (keys.includes(k) ? [...keys] : [...keys, k].sort());

function memberAuthorized(w: RuleWorld, c: Credential, ctx: EvalContext, required: ReadonlySet<Hex>, at: Pos): Reason | null {
  if (c.kind === 'key') return required.has(c.hash) ? null : 'member key not in required_signers';
  const s = w.scriptAt(c.hash, at) ?? w.memberScriptAt(c, at);
  if (!s) return 'member script unresolved';
  return evaluateNativeScript(s, ctx) ? null : 'member script not satisfied';
}

export function controlRule(
  w: RuleWorld, e: GroupEvent, self: EventRef, ctx: EvalContext, required: ReadonlySet<Hex>, at: Pos,
): RuleResult {
  if (e.tag === 'create') {
    if (!w.scriptAt(e.control, at)) return fail('control policy unresolved');
    if (e.admission !== null && !w.scriptAt(e.admission, at)) return fail('admission policy unresolved');
    if (needsNoSignature(w, e.control, at)) return fail('control policy needs no signature');
    if (needsNoSignature(w, e.admission, at)) return fail('admission policy needs no signature');
    if (!policy(w, e.control, ctx, at, [])) return fail('control policy not satisfied');
    // Consent rule: every listed key signed the create explicitly, a vkey witness alone is no consent.
    if (keysOf(w, at, e.control, e.admission).some((k) => !required.has(k))) return fail('listed key did not sign explicitly');
    return ok(self, null, {
      kind: 'version',
      version: {
        id: self, at, mode: e.mode, control: e.control, admission: e.admission, profile: e.profile,
        seq: 0n, status: 'active', createdAt: at, profileSetAt: e.profile ? at : null,
        resignedControl: [], resignedAdmission: [],
      },
    });
  }
  if (e.tag !== 'update' && e.tag !== 'dissolve' && e.tag !== 'resign') return fail('unknown event');
  const gref = resolve(e.group, self);
  if (!gref) return fail('local reference must point to an earlier event');
  const g = w.groupAt(gref, at);
  if (!g) return fail('unknown group');
  if (g.status === 'dissolved') return fail('group dissolved', g.id);
  if (e.tag === 'resign') {
    // A resign checks no seq. The key leaves every role whose current policy lists it.
    const inControl = keysOf(w, at, g.control).includes(e.key);
    const inAdmission = keysOf(w, at, g.admission).includes(e.key);
    const active = (inControl && !g.resignedControl.includes(e.key)) || (inAdmission && !g.resignedAdmission.includes(e.key));
    if (!active) return fail('key not listed in any role', g.id);
    if (!required.has(e.key)) return fail('resigning key did not sign explicitly', g.id);
    return ok(g.id, null, {
      kind: 'version',
      version: {
        ...g, at, seq: g.seq + 1n,
        resignedControl: inControl ? withKey(g.resignedControl, e.key) : [...g.resignedControl],
        resignedAdmission: inAdmission ? withKey(g.resignedAdmission, e.key) : [...g.resignedAdmission],
      },
    });
  }
  if (e.seq !== g.seq) return fail('stale seq', g.id);
  if (!policy(w, g.control, ctx, at, g.resignedControl)) return fail('control policy not satisfied', g.id);
  // A dissolve writes the dissolved version only, the world decides how instances close.
  if (e.tag === 'dissolve') return ok(g.id, null, { kind: 'version', version: { ...g, at, status: 'dissolved' } });
  const c = e.changes;
  if (c.control !== undefined && !w.scriptAt(c.control, at)) return fail('new control policy unresolved', g.id);
  if (c.admission !== undefined) {
    if (g.mode === 'open') return fail('open group has no admission policy', g.id);
    if (!w.scriptAt(c.admission, at)) return fail('new admission policy unresolved', g.id);
  }
  if (needsNoSignature(w, c.control, at)) return fail('control policy needs no signature', g.id);
  if (needsNoSignature(w, c.admission, at)) return fail('admission policy needs no signature', g.id);
  // Consent rule per role: a key the new policy lists and the current policy of the same
  // role does not list signs explicitly, so a key moving from admission into control signs again.
  if (newToRole(w, at, c.control, g.control, g.resignedControl).some((k) => !required.has(k))) {
    return fail('key new to its role did not sign explicitly', g.id);
  }
  if (newToRole(w, at, c.admission, g.admission, g.resignedAdmission).some((k) => !required.has(k))) {
    return fail('key new to its role did not sign explicitly', g.id);
  }
  // A role that gets a new policy starts without resignations. Every resigned key the new
  // policy lists counted as new to the role above and signed explicitly.
  const next: GroupVersion = {
    ...g, at, seq: g.seq + 1n, resignedControl: [...g.resignedControl], resignedAdmission: [...g.resignedAdmission],
  };
  if (c.control !== undefined) {
    next.control = c.control;
    next.resignedControl = [];
  }
  if (c.admission !== undefined) {
    next.admission = c.admission;
    next.resignedAdmission = [];
  }
  if (c.profile !== undefined) {
    next.profile = c.profile;
    next.profileSetAt = at;
  }
  return ok(g.id, null, { kind: 'version', version: next });
}

export function membershipRule(
  w: RuleWorld, e: GroupEvent, self: EventRef, ctx: EvalContext, required: ReadonlySet<Hex>, at: Pos,
): RuleResult {
  if (e.tag === 'join') {
    const subject = e.member;
    const gref = resolve(e.group, self);
    if (!gref) return fail('local reference must point to an earlier event', null, subject);
    const g = w.groupAt(gref, at);
    if (!g) return fail('unknown group', null, subject);
    if (g.status === 'dissolved') return fail('group dissolved', g.id, subject);
    const auth = memberAuthorized(w, e.member, ctx, required, at);
    if (auth) return fail(auth, g.id, subject);
    if (!w.registeredAt(e.member, at)) return fail('not a registered DRep', g.id, subject);
    if (w.openSlotAt(g.id, e.member, at)) return fail('already a member or applicant', g.id, subject);
    return ok(g.id, subject, {
      kind: 'instance',
      instance: {
        joinId: self, group: g.id, member: e.member, mode: g.mode,
        joinedAt: at, approvedAt: null, closedAt: null, closeReason: null,
      },
    });
  }
  if (e.tag !== 'approve' && e.tag !== 'leave' && e.tag !== 'remove') return fail('unknown event');
  const jref = resolve(e.join, self);
  if (!jref) return fail('local reference must point to an earlier event');
  const found = w.instanceAt(jref, at);
  if (!found) return fail('unknown join');
  const { inst, close } = found;
  const group = inst.group;
  const subject = inst.member;
  const g = w.groupAt(inst.group, at);
  if (!g) return fail('unknown group', group, subject);
  if (e.tag === 'leave') {
    if (close) return fail('join is not open', group, subject);
    const auth = memberAuthorized(w, inst.member, ctx, required, at);
    if (auth) return fail(auth, group, subject);
    return ok(group, subject, { kind: 'instance', instance: { ...inst, closedAt: at, closeReason: 'left' } });
  }
  if (g.mode === 'open') return fail(e.tag === 'remove' ? 'open group has no remove' : 'open group has no approval', group, subject);
  if (e.tag === 'approve') {
    if (close || inst.approvedAt !== null) return fail('join is not pending', group, subject);
    if (g.status === 'dissolved') return fail('group dissolved', group, subject);
    if (!policy(w, g.admission, ctx, at, g.resignedAdmission)) return fail('admission policy not satisfied', group, subject);
    return ok(group, subject, { kind: 'instance', instance: { ...inst, approvedAt: at } });
  }
  if (close) return fail('join is not open', group, subject);
  if (!policy(w, g.admission, ctx, at, g.resignedAdmission)) return fail('admission policy not satisfied', group, subject);
  // A remove of a request that was never approved rejects it.
  const reason = inst.approvedAt === null ? 'rejected' : 'removed';
  return ok(group, subject, { kind: 'instance', instance: { ...inst, closedAt: at, closeReason: reason } });
}

// Dispatches like the spec's event order: control events, then membership events.
export function eventRule(
  w: RuleWorld, e: GroupEvent, self: EventRef, ctx: EvalContext, required: ReadonlySet<Hex>, at: Pos,
): RuleResult {
  if (e.tag === 'create' || e.tag === 'update' || e.tag === 'dissolve' || e.tag === 'resign') {
    return controlRule(w, e, self, ctx, required, at);
  }
  return membershipRule(w, e, self, ctx, required, at);
}
