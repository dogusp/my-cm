// An independent second implementation of docs/VAULT-FORMAT.md, used to produce and check the
// test vectors in this folder. It shares no code with the Rust crate: Argon2id and
// ChaCha20-Poly1305 come from Node's OpenSSL, HChaCha20 (for XChaCha20), BLAKE2b and the
// deterministic CBOR encoder are written here from their specifications, each checked against
// its published test vector before any vault vector is computed.
//
// The negative vectors (v1-negative.json) are files a reader must refuse, each with the reason.
// They are built here from v1-password-only.json and a named change, and an independent reader
// written here (the opening order of docs/VAULT-FORMAT.md section 5, and a generic CBOR decoder
// with the contents' schema and deterministic encoding checked) must refuse each for that reason.
//
//   node check.mjs            check every vector's "expected" values (exit 1 on a mismatch)
//   node check.mjs --write    fill in the "expected" values from the inputs
//
// Requires Node 24.7 or later (crypto.argon2Sync). CI runs it; the Rust test
// `vectors::matches_the_vectors` checks the crate against the same files.

import { argon2Sync, createCipheriv, createDecipheriv } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => Buffer.from(text, "hex");
const concat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

function check(label, got, want) {
  if (hex(got) !== want) {
    throw new Error(`${label}: got ${hex(got)}, want ${want}`);
  }
}

// ----- BLAKE2b (RFC 7693) -----

const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const MASK = (1n << 64n) - 1n;
const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & MASK;

function blake2b(data, outLen) {
  const h = IV.slice();
  h[0] ^= 0x01010000n ^ BigInt(outLen);
  const blocks = Math.max(1, Math.ceil(data.length / 128));
  for (let i = 0; i < blocks; i++) {
    const block = Buffer.alloc(128);
    data.copy(block, 0, i * 128, Math.min(data.length, (i + 1) * 128));
    const last = i === blocks - 1;
    const t = BigInt(last ? data.length : (i + 1) * 128);
    const m = Array.from({ length: 16 }, (_, j) => block.readBigUInt64LE(j * 8));
    const v = [...h, ...IV];
    v[12] ^= t & MASK;
    v[13] ^= t >> 64n;
    if (last) v[14] ^= MASK;
    const g = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & MASK; v[d] = rotr(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & MASK; v[b] = rotr(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & MASK; v[d] = rotr(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & MASK; v[b] = rotr(v[b] ^ v[c], 63n);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10];
      g(0, 4, 8, 12, m[s[0]], m[s[1]]); g(1, 5, 9, 13, m[s[2]], m[s[3]]);
      g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]]);
      g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]]);
      g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let j = 0; j < 8; j++) h[j] ^= v[j] ^ v[j + 8];
  }
  const out = Buffer.alloc(64);
  h.forEach((word, j) => out.writeBigUInt64LE(word, j * 8));
  return out.subarray(0, outLen);
}

// RFC 7693 appendix A, and BLAKE2b-256 values from coreutils' b2sum.
check("BLAKE2b-512(abc)", blake2b(Buffer.from("abc"), 64),
  "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
check("BLAKE2b-256()", blake2b(Buffer.alloc(0), 32),
  "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
check("BLAKE2b-256(abc)", blake2b(Buffer.from("abc"), 32),
  "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");

// ----- XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03) -----

function hchacha20(key, nonce16) {
  const s = new Uint32Array(16);
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) s[12 + i] = nonce16.readUInt32LE(i * 4);
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const qr = (a, b, c, d) => {
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((w, i) => out.writeUInt32LE(s[w], i * 4));
  return out;
}

/** Ciphertext followed by the 16-byte tag. */
function xseal(key, nonce24, aad, plaintext) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce12 = concat(Buffer.alloc(4), nonce24.subarray(16, 24));
  const cipher = createCipheriv("chacha20-poly1305", subkey, nonce12, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return concat(cipher.update(plaintext), cipher.final(), cipher.getAuthTag());
}

// Draft section 2.2.1 (HChaCha20) and appendix A.3.1 (AEAD).
check("HChaCha20", hchacha20(unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
  unhex("000000090000004a0000000031415927")),
  "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
check("XChaCha20-Poly1305", xseal(
  unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
  unhex("404142434445464748494a4b4c4d4e4f5051525354555657"),
  unhex("50515253c0c1c2c3c4c5c6c7"),
  Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")),
  "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49");

// ----- Deterministic CBOR (RFC 8949 section 4.2.1) -----

function head(major, n) {
  const m = major << 5;
  if (typeof n === "bigint") {
    if (n >= 0x100000000n) return concat([m | 27], u64(n));
    n = Number(n);
  }
  if (n < 24) return Buffer.from([m | n]);
  if (n < 0x100) return Buffer.from([m | 24, n]);
  if (n < 0x10000) return concat([m | 25], u16(n));
  if (n < 0x100000000) return concat([m | 26], u32(n));
  return concat([m | 27], u64(n));
}

class Bytes { constructor(b) { this.b = b; } }

function cbor(value) {
  if (value instanceof Bytes) return concat(head(2, value.b.length), value.b);
  if (typeof value === "string") { const b = Buffer.from(value, "utf8"); return concat(head(3, b.length), b); }
  if (typeof value === "bigint") return head(0, value);
  if (typeof value === "number") return head(0, value);
  if (Array.isArray(value)) return concat(head(4, value.length), ...value.map(cbor));
  // A map: keys sorted by their encoded bytes, compared bytewise.
  const pairs = Object.entries(value).filter(([, v]) => v !== undefined)
    .map(([k, v]) => [cbor(k), cbor(v)]);
  pairs.sort(([a], [b]) => Buffer.compare(a, b));
  return concat(head(5, pairs.length), ...pairs.flat());
}

check("CBOR", cbor({ entries: [] }), "a167656e747269657380");

/** The plaintext, or null when the tag does not verify. */
function xopen(key, nonce24, aad, sealed) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce12 = concat(Buffer.alloc(4), nonce24.subarray(16, 24));
  const decipher = createDecipheriv("chacha20-poly1305", subkey, nonce12, { authTagLength: 16 });
  const text = sealed.subarray(0, sealed.length - 16);
  decipher.setAAD(aad, { plaintextLength: text.length });
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  try {
    return concat(decipher.update(text), decipher.final());
  } catch {
    return null;
  }
}

// ----- The vault format, version 1 -----

const MAGIC = Buffer.from("MYCMVLT\0", "latin1");

function secretValue(s) {
  const b = (field) => (s[field] === undefined ? undefined : new Bytes(unhex(s[field])));
  const t = (field) => s[field];
  switch (s.kind) {
    case "password": return { password: { user: t("user"), password: b("password_hex") } };
    case "ssh_key": return { ssh_key: {
      user: t("user"), passphrase: b("passphrase_hex"), public_key: t("public_key"),
      certificate: t("certificate"), private_key: b("private_key_hex") } };
    case "key_passphrase": return { key_passphrase: {
      user: t("user"), key_file: t("key_file"), passphrase: b("passphrase_hex") } };
    case "token": return { token: { user: t("user"), token: b("token_hex") } };
    default: throw new Error(`unknown kind ${s.kind}`);
  }
}

function contents(entries) {
  const sorted = entries.slice().sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)));
  return cbor({ entries: sorted.map((e) => ({
    id: new Bytes(unhex(e.id_hex)),
    name: e.name,
    hosts: e.hosts.length ? e.hosts : undefined,
    notes: e.notes.length ? e.notes : undefined,
    secret: secretValue(e.secret),
    created: BigInt(e.created),
    modified: BigInt(e.modified),
  })) });
}

function compute(v) {
  if (v.test_parameters !== true) throw new Error("vectors must be marked test_parameters");
  const vaultKey = unhex(v.vault_key_hex);
  const prefix = concat(MAGIC, u16(1), u16(0), unhex(v.vault_id_hex));
  const passwordDescriptor = concat([1], u16(29), [0x13], u32(v.kdf.memory_kib),
    u32(v.kdf.passes), u32(v.kdf.lanes), unhex(v.salt_hex));
  const passwordAad = concat(prefix, passwordDescriptor);
  const kek = argon2Sync("argon2id", {
    message: Buffer.from(v.password, "utf8"), nonce: unhex(v.salt_hex),
    parallelism: v.kdf.lanes, tagLength: 32, memory: v.kdf.memory_kib, passes: v.kdf.passes,
  });
  const passwordWrapped = xseal(kek, unhex(v.password_slot_nonce_hex), passwordAad, vaultKey);
  let slots = concat(passwordDescriptor, unhex(v.password_slot_nonce_hex), passwordWrapped);
  let keyringAad;
  if (v.keyring_key_hex) {
    const descriptor = Buffer.from([2, 0, 0]);
    keyringAad = concat(prefix, descriptor);
    const wrapped = xseal(unhex(v.keyring_key_hex), unhex(v.keyring_slot_nonce_hex), keyringAad, vaultKey);
    slots = concat(slots, descriptor, unhex(v.keyring_slot_nonce_hex), wrapped);
  }
  const plaintext = contents(v.entries);
  const bodyAad = concat(prefix, u64(v.generation), [v.keyring_key_hex ? 2 : 1], slots,
    unhex(v.body_nonce_hex), u32(plaintext.length + 16));
  const body = xseal(vaultKey, unhex(v.body_nonce_hex), bodyAad, plaintext);
  const covered = concat(bodyAad, body);
  const file = concat(covered, blake2b(covered, 32));
  const expected = {
    password_kek_hex: hex(kek),
    password_slot_aad_hex: hex(passwordAad),
    contents_cbor_hex: hex(plaintext),
    file_hex: hex(file),
  };
  if (keyringAad) expected.keyring_slot_aad_hex = hex(keyringAad);
  return expected;
}

// ----- An independent reader -----

class Refused extends Error {}
const refuse = (reason) => { throw new Refused(reason); };

/** A generic CBOR decoder: definite and indefinite lengths, tags, any head form. */
function decodeCbor(buf) {
  let pos = 0;
  const BREAK = Symbol("break");
  const take = (n) => {
    if (pos + n > buf.length) refuse("invalid_contents");
    const out = buf.subarray(pos, pos + n);
    pos += n;
    return out;
  };
  const item = () => {
    const initial = take(1)[0];
    const major = initial >> 5;
    const info = initial & 31;
    let arg = null;
    if (info < 24) arg = BigInt(info);
    else if (info <= 27) arg = BigInt("0x" + take(1 << (info - 24)).toString("hex"));
    else if (info !== 31) refuse("invalid_contents");
    if (major === 7) return info === 31 ? BREAK : { float: arg };
    if (arg === null && (major === 0 || major === 1 || major === 6)) refuse("invalid_contents");
    const items = (each) => {
      const out = [];
      if (arg !== null) {
        for (let i = 0n; i < arg; i++) out.push(each());
      } else {
        for (;;) { const v = each(); if (v === BREAK) break; out.push(v); }
      }
      return out;
    };
    switch (major) {
      case 0: return arg;
      case 1: return { negative: arg };
      case 2: case 3: {
        const chunks = arg !== null ? [take(Number(arg))] : items(() => {
          const v = item();
          if (v === BREAK) return v;
          return major === 2 ? v.b : Buffer.from(v, "utf8");
        });
        const bytes = concat(...chunks);
        if (major === 2) return new Bytes(bytes);
        try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
        catch { return refuse("invalid_contents"); }
      }
      case 4: return items(item);
      case 5: return { pairs: items(() => { const k = item(); return k === BREAK ? k : [k, item()]; }) };
      case 6: return { tag: arg, value: item() };
      default: return refuse("invalid_contents");
    }
  };
  const value = item();
  if (pos !== buf.length) refuse("invalid_contents");
  return value;
}

// The fixed text rule of format version 1 (section 4.2): what reading refuses.
const fixedRule = (text, multiLine) => [...text].every((c) => {
  const p = c.codePointAt(0);
  const control = p < 0x20 || (p >= 0x7f && p < 0xa0);
  if (control && !(multiLine && (c === "\n" || c === "\t"))) return false;
  if (p === 0x2028 || p === 0x2029) return false;
  return !(p === 0x61c || p === 0x200e || p === 0x200f || (p >= 0x202a && p <= 0x202e)
    || (p >= 0x2066 && p <= 0x2069));
});

/** The contents' schema (section 4) on a generic value; returns it as plain objects. */
function checkContents(value) {
  const no = () => refuse("invalid_contents");
  const map = (v, keys, required) => {
    if (!v || !Array.isArray(v.pairs)) no();
    const out = {};
    for (const [k, val] of v.pairs) {
      if (typeof k !== "string" || !keys.includes(k) || k in out) no();
      out[k] = val;
    }
    for (const k of required) if (!(k in out)) no();
    return out;
  };
  const text = (v, max, multiLine = false) => {
    if (typeof v !== "string" || Buffer.byteLength(v) > max || !fixedRule(v, multiLine)) no();
    return v;
  };
  const optionalText = (v, max) => (v === undefined ? undefined : (v === "" ? no() : text(v, max)));
  const secretBytes = (v) => (v instanceof Bytes && v.b.length >= 1 && v.b.length <= 16384 ? v : no());
  const int = (v) => (typeof v === "bigint" ? v : no());
  const top = map(value, ["entries"], ["entries"]);
  if (!Array.isArray(top.entries) || top.entries.length > 10000) no();
  const entries = top.entries.map((raw) => {
    const e = map(raw, ["id", "name", "hosts", "notes", "secret", "created", "modified"],
      ["id", "name", "secret", "created", "modified"]);
    if (!(e.id instanceof Bytes) || e.id.b.length !== 16) no();
    const chars = [...text(e.name, 512)].length;
    if (chars < 1 || chars > 128 || e.name.trim() !== e.name) no();
    if (e.hosts !== undefined) {
      if (!Array.isArray(e.hosts) || e.hosts.length < 1 || e.hosts.length > 256) no();
      e.hosts.forEach((h) => { if (text(h, 512) === "") no(); });
      for (let i = 1; i < e.hosts.length; i++) {
        if (Buffer.compare(Buffer.from(e.hosts[i - 1]), Buffer.from(e.hosts[i])) >= 0) no();
      }
    }
    if (e.notes !== undefined && text(e.notes, 16384, true) === "") no();
    const kinds = map(e.secret, ["password", "ssh_key", "key_passphrase", "token"], []);
    if (Object.keys(kinds).length !== 1) no();
    const [kind, fields] = Object.entries(kinds)[0];
    const spec = {
      password: [["user", "password"], ["password"]],
      ssh_key: [["user", "passphrase", "public_key", "certificate", "private_key"], ["private_key"]],
      key_passphrase: [["user", "key_file", "passphrase"], ["passphrase"]],
      token: [["user", "token"], ["token"]],
    }[kind];
    const f = map(fields, spec[0], spec[1]);
    optionalText(f.user, 256);
    optionalText(f.public_key, 16384);
    optionalText(f.certificate, 16384);
    optionalText(f.key_file, 4096);
    for (const k of ["password", "passphrase", "private_key", "token"]) {
      if (f[k] !== undefined) secretBytes(f[k]);
    }
    int(e.created);
    int(e.modified);
    return { ...e, secret: { [kind]: f } };
  });
  for (let i = 1; i < entries.length; i++) {
    if (Buffer.compare(Buffer.from(entries[i - 1].name), Buffer.from(entries[i].name)) >= 0) no();
  }
  if (new Set(entries.map((e) => hex(e.id.b))).size !== entries.length) no();
  return { entries };
}

/** Opens a version-1 file in the order of section 5; returns nothing or throws Refused(reason). */
function read(file, password) {
  if (file.length < 8) refuse(MAGIC.subarray(0, file.length).equals(file) ? "truncated" : "not_a_vault");
  if (!file.subarray(0, 8).equals(MAGIC)) refuse("not_a_vault");
  if (file.length > 64 * 1024 * 1024) refuse("too_large");
  if (file.length < 8 + 2 + 32) refuse("truncated");
  const covered = file.subarray(0, file.length - 32);
  if (!blake2b(covered, 32).equals(file.subarray(file.length - 32))) refuse("checksum_mismatch");
  let pos = 8;
  const take = (n) => {
    if (pos + n > covered.length) refuse("malformed");
    const out = covered.subarray(pos, pos + n);
    pos += n;
    return out;
  };
  const version = take(2).readUInt16BE();
  if (version === 0) refuse("malformed");
  if (version > 1) refuse("unsupported_version");
  if (take(2).readUInt16BE() !== 0) refuse("malformed");
  const prefixEnd = pos + 16;
  take(16 + 8);
  const slots = take(1)[0];
  if (slots < 1 || slots > 2) refuse("malformed");
  const descriptorStart = pos;
  if (take(1)[0] !== 1 || take(2).readUInt16BE() !== 29 || take(1)[0] !== 0x13) refuse("malformed");
  const memory = take(4).readUInt32BE();
  const passes = take(4).readUInt32BE();
  const lanes = take(4).readUInt32BE();
  const salt = take(16);
  const descriptor = covered.subarray(descriptorStart, pos);
  const slotNonce = take(24);
  const wrapped = take(48);
  if (slots === 2) {
    if (take(1)[0] !== 2 || take(2).readUInt16BE() !== 0) refuse("malformed");
    take(24 + 48);
  }
  const bodyNonce = take(24);
  const bodyLength = take(4).readUInt32BE();
  const bodyAad = covered.subarray(0, pos);
  if (bodyLength < 16) refuse("malformed");
  const body = take(bodyLength);
  if (pos !== covered.length) refuse("malformed");
  // The test policy's bounds (the vectors' parameters are below the product's floor).
  if (lanes !== 4 || memory < 32 || passes < 1) refuse("kdf_params_rejected");
  const kek = argon2Sync("argon2id", {
    message: Buffer.from(password, "utf8"), nonce: salt, parallelism: lanes, tagLength: 32,
    memory, passes,
  });
  const vaultKey = xopen(kek, slotNonce, concat(covered.subarray(0, prefixEnd), descriptor), wrapped);
  if (vaultKey === null) refuse("wrong_password");
  const plaintext = xopen(vaultKey, bodyNonce, bodyAad, body);
  if (plaintext === null) refuse("authentication_failed");
  const contents = checkContents(decodeCbor(plaintext));
  // The deterministic encoding of what was read must be the bytes that were read.
  if (!cbor(contents).equals(plaintext)) refuse("invalid_contents");
}

// ----- The negative vectors -----

/** `{"entries": [one entry]}` with the entry's fields encoded in the order given. */
function oneEntryInOrder(fields) {
  const entry = concat(head(5, fields.length), ...fields.flatMap(([k, v]) => [cbor(k), cbor(v)]));
  return concat(head(5, 1), cbor("entries"), head(4, 1), entry);
}

/** The base vector's first entry as [key, value] pairs, in canonical order. */
function entryFields(e) {
  return [["id", new Bytes(unhex(e.id_hex))], ["name", e.name], ["secret", secretValue(e.secret)],
    ["created", BigInt(e.created)], ["modified", BigInt(e.modified)]];
}

/** Changes to the contents of the base vector, each giving plaintext a reader must refuse. */
const CONTENT_CHANGES = {
  // The canonical encoding of the first entry alone: the control case, which opens.
  canonical: (base) => oneEntryInOrder(entryFields(base.entries[0])),
  // The same entry with its keys in reverse order.
  keys_out_of_order: (base) => oneEntryInOrder(entryFields(base.entries[0]).reverse()),
  // The entries array with an indefinite length.
  indefinite_array: () => concat(head(5, 1), cbor("entries"), [0x9f, 0xff]),
  // The entries array's length in a two-byte head.
  long_head: () => concat(head(5, 1), cbor("entries"), [0x98, 0x00]),
  // A tag in front of the entries array.
  tagged: () => concat(head(5, 1), cbor("entries"), [0xd8, 0x20, 0x80]),
  // Notes present but empty (an encoder leaves them out).
  empty_notes: (base) => {
    const fields = entryFields(base.entries[0]);
    fields.splice(2, 0, ["notes", ""]);
    return oneEntryInOrder(fields);
  },
  // A name with a direction override (Trojan Source).
  bidi_name: (base) => contents([{ ...base.entries[0], name: "web\u202eadmin" }]),
  // A byte after the contents.
  trailing_byte: (base) => concat(contents(base.entries), [0x00]),
};

/** Builds one negative case's file from the base vector. */
function negativeFile(base, change) {
  const good = unhex(base.expected.file_hex);
  const reseal = (bytes) => concat(bytes.subarray(0, bytes.length - 32),
    blake2b(bytes.subarray(0, bytes.length - 32), 32));
  switch (change.kind) {
    case "flip": {
      const out = Buffer.from(good);
      out[change.offset] ^= 0x01;
      return change.reseal ? reseal(out) : out;
    }
    case "truncate": return good.subarray(0, change.length);
    case "version": {
      const out = Buffer.from(good);
      out.writeUInt16BE(change.version, 8);
      return reseal(out);
    }
    case "contents": {
      const plaintext = CONTENT_CHANGES[change.change](base);
      const bodyNonce = unhex(base.body_nonce_hex);
      // Everything before the body, with the body length of the new plaintext.
      const headLength = 8 + 2 + 2 + 16 + 8 + 1 + 3 + 29 + 24 + 48;
      const bodyAad = concat(good.subarray(0, headLength + 24), u32(plaintext.length + 16));
      const body = xseal(unhex(base.vault_key_hex), bodyNonce, bodyAad, plaintext);
      const covered = concat(bodyAad, body);
      return concat(covered, blake2b(covered, 32));
    }
    case "none": return good;
    default: throw new Error(`unknown change ${change.kind}`);
  }
}

function checkNegative(path, vector, write) {
  const base = JSON.parse(readFileSync(join(dirname(path), vector.base), "utf8"));
  // The base itself opens.
  read(unhex(base.expected.file_hex), base.password);
  let ok = true;
  for (const c of vector.cases) {
    const file = negativeFile(base, c.change);
    let reason = "opened";
    try { read(file, c.password ?? base.password); } catch (e) {
      if (!(e instanceof Refused)) throw e;
      reason = e.message;
    }
    if (reason !== c.reason) {
      console.log(`  ${c.name}: the reader says ${reason}, the vector says ${c.reason}`);
      ok = false;
    }
    if (write) c.file_hex = hex(file);
    else if (c.file_hex !== hex(file)) {
      console.log(`  ${c.name}: file differs`);
      ok = false;
    }
  }
  return ok;
}

const here = dirname(fileURLToPath(import.meta.url));
const write = process.argv.includes("--write");
let failed = false;
for (const name of readdirSync(here).filter((f) => f.endsWith(".json")).sort()) {
  const path = join(here, name);
  const vector = JSON.parse(readFileSync(path, "utf8"));
  if (vector.cases) {
    const ok = checkNegative(path, vector, write);
    if (write) writeFileSync(path, JSON.stringify(vector, null, 2) + "\n");
    console.log(`${ok ? "ok" : "MISMATCH"} ${name}`);
    failed ||= !ok;
    continue;
  }
  const expected = compute(vector);
  read(unhex(expected.file_hex), vector.password);
  if (write) {
    vector.expected = expected;
    writeFileSync(path, JSON.stringify(vector, null, 2) + "\n");
    console.log(`wrote ${name}`);
  } else if (JSON.stringify(vector.expected) !== JSON.stringify(expected)) {
    failed = true;
    console.log(`MISMATCH ${name}`);
  } else {
    console.log(`ok ${name}`);
  }
}
process.exit(failed ? 1 : 0);
