'use strict';

const editor = document.querySelector('#editor');
const rules = document.querySelector('#rules');
const config = document.querySelector('#config');
const status = document.querySelector('#status');
const notice = document.querySelector('#notice');
const download = document.querySelector('#download');
const copy = document.querySelector('#copy');
const userSettings = document.querySelector('#user-settings');

const labels = {directory: 'Directorio', file: 'Archivo', alias: 'Alias'};
const policies = [
  ['public', 'Permitir a todos'],
  ['private', 'Denegar a todos'],
  ['only-ip', 'Permitir solo estas IP o redes'],
  ['except-ip', 'Denegar estas IP o redes'],
  ['only-host', 'Permitir solo estos dominios'],
  ['except-host', 'Denegar estos dominios'],
];

function policyFields() {
  return `<label>Acceso<select data-policy>${policies.map(([value, title]) =>
    `<option value="${value}">${title}</option>`).join('')}</select></label>
    <label data-filter hidden><span></span><input spellcheck="false"></label>`;
}

function optionsFields() {
  return `<label class="check"><input type="checkbox" data-indexes> Listar archivos si falta el índice</label>
    <label class="check"><input type="checkbox" data-symlinks> Seguir enlaces simbólicos</label>
    <label class="check"><input type="checkbox" data-multiviews> Negociar variantes (MultiViews)</label>
    <label>Permitir directivas en .htaccess<select data-override>
      <option>None</option><option>FileInfo</option><option>AuthConfig</option><option>Limit</option>
    </select></label>`;
}

const rootPolicy = document.querySelector('#root-policy');
rootPolicy.innerHTML = policyFields() + optionsFields();

function readPolicy(node) {
  return {
    policy: node.querySelector('[data-policy]').value,
    targets: node.querySelector('[data-filter] input').value,
    options: ['indexes', 'symlinks', 'multiviews'].map(name => Boolean(node.querySelector('[data-' + name + ']')?.checked)),
    override: node.querySelector('[data-override]')?.value,
  };
}

function writePolicy(node, value = {}) {
  node.querySelector('[data-policy]').value = value.policy || 'public';
  node.querySelector('[data-filter] input').value = value.targets || '';
  ['indexes', 'symlinks', 'multiviews'].forEach((name, i) => {
    const field = node.querySelector('[data-' + name + ']');
    if (field) field.checked = Boolean(value.options?.[i]);
  });
  const override = node.querySelector('[data-override]');
  if (override) override.value = value.override || 'None';
}

function addRule(type, data = {}) {
  const node = document.createElement('fieldset');
  node.dataset.type = type;
  node.className = 'rule';
  const pathLabel = {directory: 'Ruta absoluta', file: 'Nombre o patrón, por ejemplo *.html', alias: 'Ruta absoluta de destino'};
  node.innerHTML = `<legend>${labels[type]}</legend>
    ${type === 'alias' ? '<label>Ruta URL<input data-source placeholder="/recursos" spellcheck="false"></label>' : ''}
    <label>${pathLabel[type]}<input data-path spellcheck="false"></label>
    ${type === 'file' ? '<label>Limitar al directorio (opcional)<input data-scope placeholder="/var/www/html" spellcheck="false"></label>' : ''}
    ${policyFields()}${type === 'file' ? '' : optionsFields()}
    <button type="button" data-remove>Eliminar ${labels[type].toLowerCase()}</button>`;
  node.querySelector('[data-path]').value = data.path || '';
  if (type === 'alias') node.querySelector('[data-source]').value = data.source || '';
  if (type === 'file') {
    node.querySelector('[data-scope]').value = data.scope || '';
    if (!data.policy) data = {...data, policy: 'private'};
  }
  writePolicy(node, data);
  rules.append(node);
  return node;
}

function readState() {
  const form = new FormData(editor);
  return {
    ...Object.fromEntries(form),
    userdir: form.has('userdir'),
    rootPolicy: readPolicy(rootPolicy),
    rules: [...rules.children].map(node => ({
      type: node.dataset.type,
      path: node.querySelector('[data-path]').value,
      source: node.querySelector('[data-source]')?.value,
      scope: node.querySelector('[data-scope]')?.value,
      ...readPolicy(node),
    })),
  };
}

const words = value => value.trim().split(/\s+/).filter(Boolean);
const hostname = /^(?=.{1,253}\.?$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)*[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.?$/i;
const account = /^[a-z_][a-z\d_-]{0,31}$/;
const filename = /^[a-z\d._-]+$/i;
const pattern = /^[a-z\d._*?-]+$/i;
const folderName = /^[a-z\d_.-]+$/i;

function requireValid(valid, message) {
  if (!valid) throw new Error(message);
}

function cleanPath(value, label) {
  const path = value.trim().replace(/\/+$/, '') || (value.trim() === '/' ? '/' : '');
  requireValid(path !== '/' && /^\/[\p{L}\p{N}_. -]+(?:\/[\p{L}\p{N}_. -]+)*$/u.test(path) &&
    !path.split('/').some(part => part === '.' || part === '..'), label + ' debe ser una ruta absoluta de directorio o archivo.');
  return path;
}

function isIp(value) {
  const [address, mask, extra] = value.split('/');
  if (!address || extra !== undefined) return false;
  let max = 32;
  if (address.includes(':')) {
    if (!/^[a-f\d:.]+$/i.test(address)) return false;
    try { new URL('http://[' + address + ']/'); } catch { return false; }
    max = 128;
  } else if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(address) ||
             address.split('.').some(part => Number(part) > 255 || String(Number(part)) !== part)) {
    return false;
  }
  return mask === undefined || (/^\d{1,3}$/.test(mask) && Number(mask) <= max);
}

function access(rule) {
  if (rule.policy === 'public') return ['Require all granted'];
  if (rule.policy === 'private') return ['Require all denied'];
  const type = rule.policy.endsWith('-ip') ? 'ip' : 'host';
  const targets = words(rule.targets);
  requireValid(targets.length && targets.every(item => type === 'ip' ? isIp(item) : hostname.test(item) && !item.endsWith('.')),
    type === 'ip' ? 'Introduce IP o redes CIDR válidas, separadas por espacios.' : 'Introduce dominios válidos, separados por espacios.');
  if (rule.policy.startsWith('only')) return ['Require ' + type + ' ' + targets.join(' ')];
  return ['<RequireAll>', '    Require all granted', '    Require not ' + type + ' ' + targets.join(' '), '</RequireAll>'];
}

function block(tag, argument, contents) {
  return ['<' + tag + ' ' + argument + '>', ...contents.map(line => '    ' + line), '</' + tag + '>'];
}

function directory(path, rule, extra = []) {
  const available = ['Indexes', 'FollowSymLinks', 'MultiViews'];
  const options = available.filter((_, i) => rule.options[i]);
  return block('Directory', '"' + path + '"', [
    'Options ' + (options.join(' ') || 'None'),
    'AllowOverride ' + rule.override,
    ...access(rule),
    ...extra,
  ]);
}

function generate(state) {
  const host = state.host.trim();
  const port = Number(state.port);
  requireValid(hostname.test(host), 'Introduce un nombre de servidor válido.');
  requireValid(Number.isInteger(port) && port > 0 && port <= 65535, 'Introduce un puerto entre 1 y 65535.');
  const root = cleanPath(state.root, 'La raíz de documentos');
  const log = cleanPath(state.log, 'El registro de errores');
  const indexes = words(state.index);
  requireValid(indexes.length && indexes.every(v => filename.test(v) && !['.', '..', 'disabled'].includes(v)), 'Introduce nombres de archivos de inicio válidos.');
  const directories = new Map([[root, state.rootPolicy]]);
  const aliases = new Map();
  const fileRules = new Map();
  const accounts = [...new Set(words(state.accounts))];
  if (state.userdir) {
    requireValid(folderName.test(state.userFolder) && !['.', '..', 'disabled', 'enabled'].includes(state.userFolder), 'Introduce un nombre de carpeta personal válido.');
    requireValid(accounts.length && accounts.every(name => account.test(name)), 'Introduce una o más cuentas Linux válidas.');
  }
  for (const rule of state.rules) {
    if (rule.type === 'file') {
      const name = rule.path.trim();
      const scope = rule.scope.trim() ? cleanPath(rule.scope, 'El directorio del archivo') : '';
      requireValid(pattern.test(name) && !['.', '..'].includes(name), 'Introduce un nombre de archivo o un patrón válido.');
      if (!fileRules.has(scope)) fileRules.set(scope, new Map());
      const scoped = fileRules.get(scope);
      requireValid(!scoped.has(name), 'Hay reglas duplicadas para el mismo archivo y directorio.');
      scoped.set(name, block('Files', '"' + name + '"', access(rule)));
      continue;
    }
    const path = cleanPath(rule.path, 'El directorio');
    requireValid(!directories.has(path), 'Cada ruta de directorio debe tener una sola regla.');
    directories.set(path, rule);
    if (rule.type === 'alias') {
      const source = rule.source.trim().replace(/\/+$/, '');
      requireValid(/^\/(?:[a-z\d_-]+\/)*[a-z\d_-]+$/i.test(source), 'Introduce una ruta de alias como /recursos.');
      requireValid(!aliases.has(source), 'Hay dos alias con la misma ruta URL.');
      aliases.set(source, path);
    }
  }
  const body = [
    'ServerName ' + host,
    'DocumentRoot "' + root + '"',
    'ErrorLog "' + log + '"',
    'DirectoryIndex disabled',
    'DirectoryIndex ' + indexes.join(' '),
  ];
  const append = lines => body.push('', ...lines);
  const sortedAliases = [...aliases].sort(([a], [b]) => b.length - a.length);
  if (aliases.size) append(sortedAliases.map(([source, target]) => 'Alias "' + source + '" "' + target + '"'));
  for (const [path, rule] of directories) {
    append(directory(path, rule, [...(fileRules.get(path)?.values() || [])].flat()));
  }
  for (const [scope, files] of fileRules) {
    if (directories.has(scope)) continue;
    const lines = [...files.values()].flat();
    append(scope ? block('Directory', '"' + scope + '"', lines) : lines);
  }
  if (state.userdir) {
    append(['UserDir disabled', 'UserDir ' + state.userFolder, 'UserDir enabled ' + accounts.join(' ')]);
    append(block('Directory', '"/home/*/' + state.userFolder + '"', [
      'Options None', 'AllowOverride None', 'Require all granted',
    ]));
  } else {
    append(['<IfModule mod_userdir.c>', '    UserDir disabled', '</IfModule>']);
  }
  return '# Apache 2.4 · Debian / Ubuntu\n' + block('VirtualHost', '*:' + port, body).map(line => line.trimEnd()).join('\n') + '\n';
}

function displayCode(value) {
  config.replaceChildren(...value.split('\n').flatMap((line, i) => {
    const token = document.createElement('span');
    const match = line.match(/^(\s*)(\S+)(.*)$/);
    if (match) {
      token.className = match[2].startsWith('#') ? 'comment' : match[2].startsWith('<') ? 'tag' : 'directive';
      token.textContent = token.className === 'directive' ? match[1] + match[2] : line;
    }
    const suffix = token.className === 'directive' ? match[3] : '';
    return [i ? '\n' : '', token, suffix];
  }));
}

function command(title, value) {
  const box = document.createElement('div');
  box.className = 'command';
  const name = document.createElement('strong');
  name.textContent = title;
  const pre = document.createElement('pre');
  const text = document.createElement('code');
  text.textContent = value;
  pre.append(text);
  box.append(name, pre);
  return box;
}

function renderCommands(state) {
  const port = Number(state.port);
  const host = state.host.trim();
  const validPort = Number.isInteger(port) && port > 0 && port <= 65535;
  const endpoint = 'http://127.0.0.1' + (validPort && port !== 80 ? ':' + port : '') + '/';
  const check = hostname.test(host) ? "curl -I -H 'Host: " + host + "' " + endpoint : 'curl -I ' + endpoint;
  const steps = [
    ['Instalar Apache', 'sudo apt update\nsudo apt install apache2'],
    ['Instalar el archivo descargado', 'sudo install -m 644 intranet.conf /etc/apache2/sites-available/intranet.conf'],
  ];
  if (validPort && port !== 80) steps.push([
    'Si el puerto todavía no está configurado, añade esta directiva en /etc/apache2/ports.conf',
    'Listen ' + port,
  ]);
  if (state.rules.some(rule => rule.type === 'alias')) steps.push(['Habilitar el módulo de alias', 'sudo a2enmod alias']);
  if ([state.rootPolicy, ...state.rules].some(rule => rule.options[2])) steps.push(['Habilitar la negociación de contenido', 'sudo a2enmod negotiation']);
  if (state.userdir) steps.push(['Habilitar espacios personales', 'sudo a2enmod userdir']);
  steps.push(
    ['Habilitar y comprobar la sintaxis', 'sudo a2ensite intranet.conf\nsudo apachectl configtest'],
    ['Aplicar si la comprobación devuelve Syntax OK', 'sudo systemctl reload apache2'],
    ['Arrancar, detener, reiniciar o consultar el estado', 'sudo systemctl start apache2\nsudo systemctl stop apache2\nsudo systemctl restart apache2\nsystemctl status apache2'],
    ['Comprobar la respuesta HTTP', check],
    ['Consultar procesos, puertos y registros del servicio', 'ps -C apache2 -o pid,user,args\nsudo ss -ltnp | grep apache2\nsudo journalctl -u apache2 -n 50']
  );
  document.querySelector('#commands').replaceChildren(...steps.map(([title, value]) => command(title, value)));
}

let currentConfig = '';
function update() {
  const state = readState();
  userSettings.hidden = !state.userdir;
  for (const node of [rootPolicy, ...rules.children]) {
    const policy = node.querySelector('[data-policy]').value;
    const filter = node.querySelector('[data-filter]');
    filter.hidden = !policy.includes('-');
    filter.querySelector('span').textContent = policy.endsWith('-ip') ? 'IP o redes CIDR' : 'Dominios';
  }
  const users = words(state.accounts).filter(name => account.test(name));
  const userHost = hostname.test(state.host.trim()) ? state.host.trim() : 'localhost';
  const port = /^\d{1,5}$/.test(state.port) && Number(state.port) !== 80 ? ':' + Number(state.port) : '';
  const userSpaces = users.map(name => '/home/' + name + '/' + state.userFolder + ' · http://' + userHost + port + '/~' + name + '/');
  document.querySelector('#spaces').replaceChildren(...userSpaces.map(space => {
    const p = document.createElement('p');
    p.textContent = space;
    return p;
  }));
  renderCommands(state);
  try {
    currentConfig = generate(state);
    status.textContent = 'Campos válidos · pendiente de configtest';
    status.classList.remove('error');
  } catch (error) {
    currentConfig = '';
    status.textContent = error.message;
    status.classList.add('error');
  }
  displayCode(currentConfig);
  download.disabled = copy.disabled = !currentConfig;
  try { localStorage.setItem('consola-http-config', JSON.stringify(state)); } catch { /* El editor puede funcionar sin almacenamiento local. */ }
}

function navigate() {
  const sections = [...editor.querySelectorAll('section')];
  const id = sections.some(section => '#' + section.id === location.hash) ? location.hash : '#sitio';
  sections.forEach(section => { section.hidden = '#' + section.id !== id; });
  document.querySelectorAll('nav a').forEach(link => {
    if (link.hash === id) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
}

editor.addEventListener('submit', event => event.preventDefault());
editor.addEventListener('input', update);
editor.addEventListener('click', event => {
  const add = event.target.closest('[data-add]');
  const remove = event.target.closest('[data-remove]');
  if (add) {
    const node = addRule(add.dataset.add);
    update();
    node.querySelector('input').focus();
  }
  if (remove) {
    const type = remove.closest('fieldset').dataset.type;
    remove.closest('fieldset').remove();
    update();
    editor.querySelector('[data-add="' + type + '"]').focus();
  }
});
download.addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([currentConfig], {type: 'text/plain;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'intranet.conf';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  notice.textContent = 'Configuración descargada.';
});
copy.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(currentConfig);
    notice.textContent = 'Configuración copiada.';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(config);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    notice.textContent = 'Texto seleccionado. Usa el atajo de copia del navegador.';
  }
});

try {
  const saved = JSON.parse(localStorage.getItem('consola-http-config'));
  if (saved) {
    for (const name of ['host', 'port', 'root', 'index', 'log', 'userFolder', 'accounts']) {
      if (typeof saved[name] === 'string') editor.elements[name].value = saved[name];
    }
    editor.elements.userdir.checked = Boolean(saved.userdir);
    writePolicy(rootPolicy, saved.rootPolicy);
    for (const rule of saved.rules || []) {
      if (Object.hasOwn(labels, rule.type)) addRule(rule.type, rule);
    }
  }
} catch { /* Se usan los valores iniciales si el borrador no se puede leer. */ }
window.addEventListener('hashchange', navigate);
navigate();
update();
