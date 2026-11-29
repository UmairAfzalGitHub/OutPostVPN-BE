'use strict';

/**
 * The little of the DNS wire format the Shield resolver needs: read the question
 * of a query, and build the answer for a blocked name. Everything else is passed
 * upstream byte for byte.
 */

const TYPE_A = 1;
const TYPE_AAAA = 28;
const CLASS_IN = 1;
/** How long a client may remember that a name is blocked. */
const BLOCK_TTL_SECONDS = 300;

/**
 * @param {Buffer} msg
 * @returns {{ name: string, type: number, klass: number, end: number } | null}
 *   null for anything that isn't a plain, single-question query.
 */
function parseQuery(msg) {
  if (!Buffer.isBuffer(msg) || msg.length < 17) return null;
  const flags = msg.readUInt16BE(2);
  if (flags & 0x8000) return null; // a response
  if (flags & 0x7800) return null; // not a standard query
  if (msg.readUInt16BE(4) !== 1) return null;

  const labels = [];
  let offset = 12;
  let nameLength = 0;
  for (;;) {
    if (offset >= msg.length) return null;
    const length = msg[offset];
    offset += 1;
    if (length === 0) break;
    if (length > 63 || offset + length > msg.length) return null; // compression isn't valid here
    nameLength += length + 1;
    if (nameLength > 254) return null;
    labels.push(msg.toString('latin1', offset, offset + length));
    offset += length;
  }
  if (offset + 4 > msg.length) return null;

  return {
    name: labels.join('.').toLowerCase(),
    type: msg.readUInt16BE(offset),
    klass: msg.readUInt16BE(offset + 2),
    end: offset + 4,
  };
}

/**
 * The reply for a blocked name: the unroutable address for A and AAAA, and an
 * empty answer for every other type (so, for example, HTTPS records can't hand
 * out another way to reach it).
 */
function blockedReply(msg, question) {
  let address = null;
  if (question.klass === CLASS_IN && question.type === TYPE_A) address = Buffer.alloc(4);
  if (question.klass === CLASS_IN && question.type === TYPE_AAAA) address = Buffer.alloc(16);

  const header = Buffer.alloc(12);
  msg.copy(header, 0, 0, 2); // id
  const recursionDesired = msg.readUInt16BE(2) & 0x0100;
  header.writeUInt16BE(0x8000 | 0x0080 | recursionDesired, 2); // response, recursion available
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(address ? 1 : 0, 6);

  const parts = [header, msg.subarray(12, question.end)];
  if (address) {
    const record = Buffer.alloc(12);
    record.writeUInt16BE(0xc00c, 0); // the name in the question
    record.writeUInt16BE(question.type, 2);
    record.writeUInt16BE(CLASS_IN, 4);
    record.writeUInt32BE(BLOCK_TTL_SECONDS, 6);
    record.writeUInt16BE(address.length, 10);
    parts.push(record, address);
  }
  return Buffer.concat(parts);
}

/** "Couldn't answer", for when no upstream resolver replies. */
function failureReply(msg, question) {
  const reply = Buffer.from(msg.subarray(0, question.end));
  const recursionDesired = msg.readUInt16BE(2) & 0x0100;
  reply.writeUInt16BE(0x8000 | 0x0080 | recursionDesired | 2, 2); // SERVFAIL
  reply.writeUInt16BE(0, 6);
  reply.writeUInt16BE(0, 8);
  reply.writeUInt16BE(0, 10);
  return reply;
}

module.exports = { parseQuery, blockedReply, failureReply, TYPE_A, TYPE_AAAA };
