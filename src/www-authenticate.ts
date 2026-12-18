/** One challenge from a `WWW-Authenticate` header, for example `Bearer resource_metadata="…"`. */
export interface Challenge {
  /** The auth scheme in lower case, for example `bearer`. */
  scheme: string;
  /** Auth parameters with lower-case names. Quoted values are unquoted and unescaped. */
  params: Record<string, string>;
  /** A token68 value, when the challenge uses one instead of parameters. */
  token68?: string;
}

const TOKEN_CHAR = /[!#$%&'*+.^_`|~0-9A-Za-z-]/;
const TOKEN68_CHAR = /[A-Za-z0-9\-._~+/]/;

/**
 * Parse a `WWW-Authenticate` header value into challenges (RFC 9110, section 11.6.1).
 *
 * The parser is lenient: it skips what it cannot read instead of throwing, because servers in
 * the wild send slightly malformed headers and a checker should still report what it can.
 */
export function parseWwwAuthenticate(header: string): Challenge[] {
  const challenges: Challenge[] = [];
  let i = 0;
  const n = header.length;

  const skipSpaces = (): void => {
    while (i < n && (header[i] === ' ' || header[i] === '\t')) i++;
  };
  const skipSpacesAndCommas = (): void => {
    while (i < n && (header[i] === ' ' || header[i] === '\t' || header[i] === ',')) i++;
  };
  const readToken = (): string => {
    const start = i;
    while (i < n && TOKEN_CHAR.test(header.charAt(i))) i++;
    return header.slice(start, i);
  };
  const readQuoted = (): string => {
    // Assumes header[i] === '"'.
    i++;
    let value = '';
    while (i < n && header[i] !== '"') {
      if (header[i] === '\\' && i + 1 < n) i++;
      value += header.charAt(i);
      i++;
    }
    i++; // closing quote (or end of input)
    return value;
  };
  /** True when the text at `pos` looks like `name = value`, the start of an auth-param. */
  const looksLikeParam = (pos: number): boolean => {
    let j = pos;
    while (j < n && TOKEN_CHAR.test(header.charAt(j))) j++;
    if (j === pos) return false;
    while (j < n && (header[j] === ' ' || header[j] === '\t')) j++;
    if (header[j] !== '=') return false;
    j++;
    // `==` or a trailing `=` is token68 padding, not a parameter.
    if (header[j] === '=') return false;
    while (j < n && (header[j] === ' ' || header[j] === '\t')) j++;
    return j < n && header[j] !== ',';
  };

  while (i < n) {
    skipSpacesAndCommas();
    if (i >= n) break;
    const scheme = readToken();
    if (scheme === '') {
      i++; // unreadable character; skip it
      continue;
    }
    const challenge: Challenge = { scheme: scheme.toLowerCase(), params: {} };
    challenges.push(challenge);
    skipSpaces();

    // token68 form: `Basic dXNlcjpwYXNz`
    if (i < n && header[i] !== ',' && !looksLikeParam(i)) {
      const start = i;
      while (i < n && TOKEN68_CHAR.test(header.charAt(i))) i++;
      while (i < n && header[i] === '=') i++;
      if (i > start) challenge.token68 = header.slice(start, i);
      continue;
    }

    // auth-param list: `name=value, name="value"`
    for (;;) {
      skipSpacesAndCommas();
      if (i >= n || !looksLikeParam(i)) break;
      const name = readToken().toLowerCase();
      skipSpaces();
      i++; // '='
      skipSpaces();
      const value = header[i] === '"' ? readQuoted() : readToken();
      challenge.params[name] = value;
      skipSpaces();
    }
  }
  return challenges;
}

/** The first `Bearer` challenge in a header, if any. */
export function findBearerChallenge(header: string | null): Challenge | undefined {
  if (header === null) return undefined;
  return parseWwwAuthenticate(header).find((challenge) => challenge.scheme === 'bearer');
}
