/**
 * Cloudflare Worker — heuristic bot detection
 * ---------------------------------------------
 * A free-tier alternative to the paid Bot Management add-on.
 * Bot Management uses Cloudflare's ML model trained on traffic across
 * their whole network — this Worker can't replicate that model, but it
 * scores requests using signals that are available for free on every
 * Worker via request.cf and headers, and blocks/challenges anything
 * that scores as clearly non-human.
 *
 * Treat this as a second layer, not a replacement for:
 * - Bot Fight Mode (free, Security -> Bots) — turn this ON too, it
 *   catches known bad bots/user-agents this script won't.
 * - Turnstile on your actual sensitive forms (login, signup, checkout)
 *   for anything scoring "suspicious" rather than outright "blocked" —
 *   see the previous rate-limit-worker.js for pairing patterns.
 *
 * SETUP
 * 1. Workers & Pages -> Create -> Worker, paste this in.
 * 2. Worker -> Triggers -> Add route for the paths you want scored,
 *    e.g. yourdomain.com/* (or scope tighter, e.g. /login*, /api/*).
 * 3. Adjust THRESHOLDS and the scoring rules below to taste — start
 *    permissive and tighten after watching real traffic in the logs
 *    (wrangler tail, or Worker -> Logs in the dashboard).
 * 4. KNOWN_GOOD_BOTS lists legitimate crawlers (search engines, uptime
 *    monitors) so you don't accidentally block Googlebot or your own
 *    monitoring — verify these against your own allow-list needs.
 */

const THRESHOLDS = {
  block: 70,     // score >= this -> hard block (403)
  challenge: 40  // score >= this -> could route to a Turnstile challenge page
};

// Legitimate automated traffic you generally want to allow through.
// Cross-check user-agent against reverse DNS in production if you need
// to be strict about e.g. verifying real Googlebot vs a spoofed UA.
const KNOWN_GOOD_BOT_PATTERNS = [
  /googlebot/i,
  /bingbot/i,
  /slackbot/i,
  /uptimerobot/i,
  /pingdom/i,
  /stripe-webhooks/i
];

function scoreRequest(request) {
  const cf = request.cf || {};
  const ua = request.headers.get('User-Agent') || '';
  const accept = request.headers.get('Accept') || '';
  const acceptLang = request.headers.get('Accept-Language');
  const referer = request.headers.get('Referer');

  let score = 0;
  const reasons = [];

  // Known-good bots bypass scoring entirely.
  if (KNOWN_GOOD_BOT_PATTERNS.some(p => p.test(ua))) {
    return { score: 0, reasons: ['known good bot'], allow: true };
  }

  // No user-agent at all is a strong signal.
  if (!ua) {
    score += 30;
    reasons.push('missing user-agent');
  }

  // Generic scripting-library user-agents (curl, python-requests, etc.)
  if (/curl|wget|python-requests|scrapy|go-http-client|axios\/|node-fetch/i.test(ua)) {
    score += 35;
    reasons.push('scripting-library user-agent');
  }

  // Real browsers send a rich Accept header; bare "*/*" alone is a signal.
  if (accept.trim() === '*/*') {
    score += 15;
    reasons.push('generic accept header');
  }

  // Missing Accept-Language is unusual for a real browser.
  if (!acceptLang) {
    score += 10;
    reasons.push('missing accept-language');
  }

  // Cloudflare's TLS fingerprint (JA3) — exact match against a known
  // automation-tool fingerprint. This list is illustrative; maintain
  // your own based on what you observe in your own traffic logs.
  const suspiciousJa3 = new Set([
    // add known automation-tool ja3 hashes here as you identify them
  ]);
  if (cf.botManagement && cf.botManagement.ja3Hash && suspiciousJa3.has(cf.botManagement.ja3Hash)) {
    score += 25;
    reasons.push('suspicious tls fingerprint');
  }

  // Free plans still get some cf.botManagement fields on Enterprise only;
  // on free/pro, cf.clientTrustScore may be undefined — guard for that.
  if (typeof cf.clientTrustScore === 'number' && cf.clientTrustScore < 10) {
    score += 20;
    reasons.push('low client trust score');
  }

  // Datacenter ASN heuristic: requests claiming to be a normal browser
  // but originating from known hosting/cloud ASNs (not residential/
  // mobile ISPs) are frequently automation running on rented VPS boxes.
  // Populate with ASNs you want flagged — cross-reference cf.asn in
  // your Worker logs to build this list from real traffic.
  const suspiciousASNs = new Set([
    // e.g. 14061 (DigitalOcean), 16509 (AWS), 15169 (Google Cloud) —
    // add deliberately, since these also carry lots of legit traffic
  ]);
  if (suspiciousASNs.has(cf.asn) && /mozilla|chrome|safari|firefox/i.test(ua)) {
    score += 15;
    reasons.push('browser UA from datacenter ASN');
  }

  // No referer on a request to a deep, non-entry page can indicate
  // direct scripted access rather than real navigation. Weak signal
  // alone, kept low-weight deliberately.
  if (!referer && request.method === 'GET') {
    score += 5;
    reasons.push('no referer');
  }

  return { score, reasons, allow: false };
}

export default {
  async fetch(request, env, ctx) {
    const result = scoreRequest(request);

    if (result.allow) {
      return fetch(request);
    }

    if (result.score >= THRESHOLDS.block) {
      return new Response(
        JSON.stringify({
          error: 'Request blocked.',
          reasons: result.reasons // remove this line in production — don't leak your detection logic to callers
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (result.score >= THRESHOLDS.challenge) {
      // Route to your Turnstile challenge page instead of blocking outright.
      // Swap this for a redirect to the turnstile-check.html page from
      // earlier, or return it inline here.
      const url = new URL(request.url);
      url.pathname = '/challenge';
      return Response.redirect(url.toString(), 302);
    }

    return fetch(request); // low score, pass through
  }
};
