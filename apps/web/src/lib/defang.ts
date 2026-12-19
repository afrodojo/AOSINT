/**
 * Client-side OPSEC safeguard (Rule 4):
 * Ensures all `.onion`, `http://`, `https://`, and `ftp://` URLs are deterministically defanged
 * prior to rendering anywhere in the React UI. Never render threat indicators as live <a> links.
 */
export function defangForDisplay(input: string): string {
  if (!input || typeof input !== 'string') return '';

  let result = input.replace(
    /\b(https?|hxxps?|ftp|fxp):\/\/([^\s/"'<>()]+)([^\s"'<>()]*)/gi,
    (_m, scheme: string, hostPart: string, rest: string) => {
      const lower = scheme.toLowerCase();
      const safeScheme =
        lower === 'http' ? 'hxxp' : lower === 'https' ? 'hxxps' : lower === 'ftp' ? 'fxp' : lower;
      const safeHost = hostPart.replace(/(?<!\[)\.(?!\])/g, '[.]');
      return `${safeScheme}://${safeHost}${rest}`;
    }
  );

  result = result.replace(
    /\b([a-z0-9-]+(?:\.[a-z0-9-]+)*)\.onion\b/gi,
    (_m, prefix: string) => `${prefix.replace(/(?<!\[)\.(?!\])/g, '[.]')}[.]onion`
  );

  return result;
}
