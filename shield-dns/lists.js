'use strict';

/**
 * Blocklists: reading the published formats, and matching names against them.
 */

/** Checked in this order, so a name on two lists counts as the more serious. */
const CATEGORIES = ['malware', 'trackers', 'ads'];

const DOMAIN_RE = /^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

const isDomain = (s) => DOMAIN_RE.test(s);

/**
 * Domains named by one line of a list. Understands hosts files
 * (`0.0.0.0 name`), one domain per line, and the Adblock rules that block a whole
 * domain (`||name^`). Anything narrower — paths, page elements, options that
 * limit where a rule applies — can't be enforced by DNS and is skipped.
 */
function parseLine(line) {
  const text = line.trim().toLowerCase();
  if (!text || text.startsWith('#') || text.startsWith('!') || text.startsWith('[')) return [];

  const rule = /^\|\|([^/^$*|]+)\^(\$third-party)?$/.exec(text);
  if (rule) return isDomain(rule[1]) ? [rule[1]] : [];

  // A hosts-file comment follows a space. A "#" anywhere else is an element
  // hiding rule such as `site.com##.banner`, which must not block the site.
  const content = text.replace(/\s+#.*$/, '');
  if (content.includes('#')) return [];

  const fields = content.split(/\s+/);
  if (fields.length > 1) {
    if (!['0.0.0.0', '127.0.0.1', '::', '::1'].includes(fields[0])) return [];
    return fields.slice(1).filter(isDomain); // "localhost" and the like have no dot
  }
  return isDomain(fields[0]) ? [fields[0]] : [];
}

/** Every domain in a list's text. */
function parseList(text) {
  const domains = new Set();
  for (const line of text.split('\n')) {
    for (const domain of parseLine(line)) domains.add(domain);
  }
  return domains;
}

/** True if `name` or a domain above it is in `set`. */
function covers(set, name) {
  let candidate = name;
  while (candidate.includes('.')) {
    if (set.has(candidate)) return true;
    candidate = candidate.slice(candidate.indexOf('.') + 1);
  }
  return false;
}

/**
 * @param {Record<string, Set<string>>} sets  domains by category
 * @param {Set<string>} allow  names that are never blocked, with their subdomains
 * @returns {string|null} the category that blocks `name`
 */
function categoryFor(name, sets, allow) {
  if (allow && covers(allow, name)) return null;
  for (const category of CATEGORIES) {
    if (sets[category] && covers(sets[category], name)) return category;
  }
  return null;
}

module.exports = { CATEGORIES, isDomain, parseLine, parseList, covers, categoryFor };
