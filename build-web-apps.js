const fs = require('fs');
const path = require('path');

const projectDir = __dirname;
const publicDir = fs.existsSync(path.join(projectDir, 'public'))
  ? path.join(projectDir, 'public')
  : projectDir;
const targets = {
  customer: {
    html: 'customer.html',
    manifest: 'customer.webmanifest',
  },
  admin: {
    html: 'admin.html',
    manifest: 'admin.webmanifest',
  },
};

function getApiOrigin() {
  const configured = String(process.env.APEX_API_BASE || '').trim();
  if (!configured) throw new Error('Set APEX_API_BASE to the deployed HTTPS backend origin before building.');

  const withProtocol = /^[a-z][a-z\d+.-]*:\/\//i.test(configured)
    ? configured
    : `https://${configured}`;
  let parsed;
  try {
    parsed = new URL(withProtocol);
  } catch (error) {
    throw new Error('APEX_API_BASE must be a valid HTTPS backend origin.');
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password
    || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error('APEX_API_BASE must be an HTTPS origin without credentials, a path, or query string.');
  }
  return parsed.origin;
}

function build(target, apiOrigin) {
  const config = targets[target];
  if (!config) throw new Error(`Unknown app target "${target}". Choose customer, admin, or all.`);

  const outputDir = path.resolve(process.env.APEX_BUILD_OUTPUT
    ? path.join(process.env.APEX_BUILD_OUTPUT, target)
    : path.join(projectDir, 'dist', target));
  fs.mkdirSync(outputDir, { recursive: true });

  let html = fs.readFileSync(path.join(publicDir, config.html), 'utf8');
  const apiMeta = /<meta name="apex-api-base" content="[^"]*" \/>/;
  if (!apiMeta.test(html)) throw new Error(`${config.html} is missing the apex-api-base meta tag.`);
  html = html.replace(apiMeta, `<meta name="apex-api-base" content="${apiOrigin}" />`);
  html = html.replace(
    /<link rel="manifest" href="\/(?:customer|admin)\.webmanifest" \/>/,
    '<link rel="manifest" href="/manifest.webmanifest" />',
  );
  fs.writeFileSync(path.join(outputDir, 'index.html'), html);

  const manifest = JSON.parse(fs.readFileSync(path.join(publicDir, config.manifest), 'utf8'));
  manifest.id = '/';
  manifest.start_url = '/';
  manifest.scope = '/';
  fs.writeFileSync(path.join(outputDir, 'manifest.webmanifest'), `${JSON.stringify(manifest, null, 2)}\n`);

  for (const asset of ['app.js', 'styles.css', 'apex-logo.svg', 'apex-sw.js']) {
    fs.copyFileSync(path.join(publicDir, asset), path.join(outputDir, asset));
  }
  console.log(`Built ${target} app in ${outputDir}`);
}

const target = process.argv[2];
if (target !== 'all' && !targets[target]) {
  throw new Error('Choose a target: customer, admin, or all.');
}
const apiOrigin = getApiOrigin();
for (const appTarget of target === 'all' ? Object.keys(targets) : [target]) {
  build(appTarget, apiOrigin);
}
