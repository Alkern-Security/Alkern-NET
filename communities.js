'use strict';
// Names for BGP communities: the IANA well-known ones, plus cache/communities.json for your own
// ({ "64947:1*": "name" }, * = any digits). No name is guessed: an unknown community shows its value only.

const fs = require('fs');
const path = require('path');

const WELL_KNOWN = {
  '65535:0': 'Graceful shutdown', // RFC 8326
  '65535:6': 'LLGR stale', // RFC 9494
  '65535:7': 'No LLGR',
  '65535:666': 'Blackhole', // RFC 7999
  '65535:65281': 'No export', // RFC 1997
  '65535:65282': 'No advertise',
  '65535:65283': 'No export subconfed',
  '65535:65284': 'No peer' // RFC 3765
};

let own = { mtime: -1, rules: [] };

function ownRules() {
  const file = path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'communities.json');
  try {
    const mtime = fs.statSync(file).mtimeMs;
    if (mtime !== own.mtime) {
      const rules = Object.entries(JSON.parse(fs.readFileSync(file, 'utf8')))
        .filter(([k, v]) => /^[\d:*]+$/.test(k) && typeof v === 'string')
        .map(([k, v]) => [new RegExp(`^${k.replace(/\*/g, '\\d*')}$`), v.slice(0, 80)]);
      own = { mtime, rules };
    }
    return own.rules;
  } catch {
    return []; // no file or not valid JSON: well-known names only
  }
}

function describe(text) {
  const rules = ownRules();
  return (String(text || '').match(/\d+(?::\d+){1,2}/g) || []).map(value => {
    const hit = rules.find(([re]) => re.test(value));
    return { value, name: (hit && hit[1]) || WELL_KNOWN[value] || null };
  });
}

module.exports = { describe };
