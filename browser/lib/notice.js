// Turns a connection failure message into a next step for the user.
// Matches the exact messages thrown by background.js; unknown messages get no advice.

const RULES = [
  [
    /rejected access token/i,
    "The token was refused. It may have expired or been revoked. Ask the gateway administrator for a new browser token, then paste it into this profile.",
    "profile",
  ],
  [
    /certificate (mismatch|pin)|termination mismatch/i,
    "The gateway's certificate is not the one this profile expects. Do not continue on an untrusted network. If the administrator rotated the certificate, update the profile's pin.",
    "profile",
  ],
  [
    /controlled by another/i,
    "Another extension or a browser setting owns the proxy. Disable it, then retry.",
    null,
  ],
  [
    /failed to fetch|networkerror|aborted|timed? ?out|status probe failed/i,
    "The gateway did not answer. Check your network and the profile's host and port; the extension keeps retrying.",
    "profile",
  ],
];

/** @returns {{advice: string, action: "profile"|null}|null} */
export function failureAdvice(message) {
  const text = String(message ?? "");
  for (const [re, advice, action] of RULES) {
    if (re.test(text)) return { advice, action };
  }
  return null;
}
