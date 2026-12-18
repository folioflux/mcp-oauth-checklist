export type JsonObject = Record<string, unknown>;

export interface HttpResult {
  /** HTTP status, or 0 when the request failed before a response arrived. */
  status: number;
  /** Final URL after redirects. */
  url: string;
  redirected: boolean;
  headers: Headers;
  /** The parsed body when it is a JSON object. */
  json?: JsonObject;
  /** Why the request or JSON parsing failed, if it did. */
  error?: string;
}

export interface RequestOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  fetch: typeof fetch;
}

const MAX_BODY_BYTES = 1_000_000;

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Send a request and read the body as a JSON object when possible. Never throws. */
export async function request(url: string, init: RequestOptions): Promise<HttpResult> {
  let response: Response;
  try {
    response = await init.fetch(url, {
      method: init.method ?? 'GET',
      headers: { accept: 'application/json', ...init.headers },
      body: init.body,
      redirect: 'follow',
      signal: AbortSignal.timeout(init.timeoutMs),
    });
  } catch (error) {
    return {
      status: 0,
      url,
      redirected: false,
      headers: new Headers(),
      error: describeError(error, init.timeoutMs),
    };
  }

  const result: HttpResult = {
    status: response.status,
    url: response.url === '' ? url : response.url,
    redirected: response.redirected,
    headers: response.headers,
  };

  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    result.error = describeError(error, init.timeoutMs);
    return result;
  }
  if (text.length > MAX_BODY_BYTES) {
    result.error = 'response body is larger than 1 MB';
    return result;
  }
  if (text.trim() === '') return result;
  try {
    const parsed: unknown = JSON.parse(text);
    if (isJsonObject(parsed)) result.json = parsed;
    else result.error = 'response body is JSON but not an object';
  } catch {
    result.error = 'response body is not JSON';
  }
  return result;
}

function describeError(error: unknown, timeoutMs: number): string {
  if (error instanceof Error) {
    if (error.name === 'TimeoutError') return `no response within ${timeoutMs} ms`;
    const cause = (error as Error & { cause?: unknown }).cause;
    if (cause instanceof Error && cause.message !== '') return safeText(cause.message);
    return safeText(error.message);
  }
  return 'request failed';
}

/**
 * Make text from a server safe to print: drop control characters (which could rewrite the
 * terminal) and cap the length.
 */
export function safeText(value: unknown, max = 200): string {
  const text = typeof value === 'string' ? value : String(value);
  // eslint-disable-next-line no-control-regex
  const clean = text.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

/** Read a string array field, or undefined when the field is missing or not a string array. */
export function stringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const items: unknown[] = value;
  return items.every((item): item is string => typeof item === 'string') ? items : undefined;
}
