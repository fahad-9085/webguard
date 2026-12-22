// Browser feedback only. Network safety must be enforced separately on the server.
export function validateAddress(input) {
  const value = input.trim()
  if (!value) return { error: 'Enter a website address.' }
  if (/^[a-z][\w+.-]*:/i.test(value) && !/^https?:\/\//i.test(value) &&
      !/^[\w.-]+\.\w+:\d+([/?#]|$)/.test(value)) {
    return { error: 'Use HTTP or HTTPS, for example https://example.com.' }
  }
  const address = /^https?:\/\//i.test(value) ? value : 'https://' + value
  const authority = address.split('/')[2].split(/[?#]/)[0]
  if (authority.includes('@')) return { error: 'Remove credentials from the address.' }

  const invalid = { error: 'Enter a domain like example.com with a standard web port.' }
  if (!authority || /[\s\\\x00-\x1f]/.test(value) || value.length > 2048) return invalid
  try {
    const url = new URL(address)
    const labels = url.hostname.split('.')
    const validLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
    if (url.port || url.hostname.length > 253 || labels.length < 2 ||
        !labels.every(label => validLabel.test(label)) ||
        !/^(?:[a-z]{2,63}|xn--.+)$/.test(labels.at(-1)) ||
        ['localhost', 'local', 'internal'].includes(labels.at(-1))) return invalid
    return { normalized: url.href }
  } catch {
    return invalid
  }
}
