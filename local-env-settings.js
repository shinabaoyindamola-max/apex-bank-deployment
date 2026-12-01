function mergeLocalEnvContents(existingContents, settings) {
  const keys = new Set(Object.keys(settings));
  const preservedLines = String(existingContents || '').split(/\r?\n/).filter((line) => {
    const match = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    return !match || !keys.has(match[1]);
  });
  const base = preservedLines.join('\n').replace(/\n+$/, '');
  const entries = Object.entries(settings).map(([key, value]) => `${key}=${JSON.stringify(value)}`);
  return [base, ...entries].filter(Boolean).join('\n') + '\n';
}

module.exports = { mergeLocalEnvContents };
