// Technology catalog: the vocabulary the stack picker and the fetchers share.
//
// Every entry says how to ask each feed about that technology:
//   osv  - exact package + ecosystem lookup (precise, version-aware)
//   nvd  - keyword search plus CPE tokens used to keep only relevant CVEs
//   ghsa - GitHub advisories ecosystem (only for package ecosystems)
//
// `sample` is a realistic version used to prefill the picker; it is not a claim
// about what anyone runs.

export const CATALOG = [
  // --- web servers / proxies -------------------------------------------------
  { id: 'nginx', name: 'nginx', category: 'Web server', sample: '1.24.0', osv: null, nvd: { keyword: 'nginx', cpe: { vendor: 'nginx', product: 'nginx' }, requireSubject: ['nginx'] } },
  { id: 'apache-httpd', name: 'Apache HTTP Server', category: 'Web server', sample: '2.4.58', osv: null, nvd: { keyword: 'Apache HTTP Server', cpe: { vendor: 'apache', product: 'http_server' }, requireSubject: ['apache http server', 'httpd'] } },
  { id: 'caddy', name: 'Caddy', category: 'Web server', sample: '2.7.6', osv: null, nvd: { keyword: 'Caddy web server', cpe: { vendor: 'caddyserver', product: 'caddy' }, requireSubject: ['caddy'] } },
  { id: 'traefik', name: 'Traefik', category: 'Web server', sample: '2.11.0', osv: null, nvd: { keyword: 'Traefik', cpe: { vendor: 'traefik', product: 'traefik' }, requireSubject: ['traefik'] } },

  // --- runtimes and languages ------------------------------------------------
  { id: 'nodejs', name: 'Node.js', category: 'Runtime', sample: '20.11.0', osv: null, nvd: { keyword: 'Node.js', cpe: { vendor: 'nodejs', product: 'node.js' }, requireSubject: ['node.js', 'nodejs'] } },
  { id: 'php', name: 'PHP', category: 'Runtime', sample: '8.2.15', osv: null, nvd: { keyword: 'PHP', cpe: { vendor: 'php', product: 'php' }, requireSubject: ['php'] } },
  { id: 'python', name: 'Python', category: 'Runtime', sample: '3.11.8', osv: null, nvd: { keyword: 'Python', cpe: { vendor: 'python', product: 'python' }, requireSubject: ['python'] } },
  { id: 'dotnet', name: '.NET', category: 'Runtime', sample: '8.0.1', osv: null, nvd: { keyword: '.NET', cpe: { vendor: 'microsoft', product: '.net' }, requireSubject: ['.net'] } },
  { id: 'java', name: 'Java (OpenJDK)', category: 'Runtime', sample: '21.0.1', osv: null, nvd: { keyword: 'OpenJDK', cpe: { vendor: 'oracle', product: 'openjdk' }, requireSubject: ['openjdk', 'java'] } },
  { id: 'go', name: 'Go', category: 'Runtime', sample: '1.22.0', osv: null, nvd: { keyword: 'Golang', cpe: { vendor: 'golang', product: 'go' }, requireSubject: ['go', 'golang'] } },

  // --- javascript / typescript packages --------------------------------------
  { id: 'react', name: 'React', category: 'JavaScript', sample: '18.2.0', osv: { ecosystem: 'npm', package: 'react' }, nvd: null },
  { id: 'nextjs', name: 'Next.js', category: 'JavaScript', sample: '14.1.0', osv: { ecosystem: 'npm', package: 'next' }, nvd: null },
  { id: 'express', name: 'Express', category: 'JavaScript', sample: '4.18.2', osv: { ecosystem: 'npm', package: 'express' }, nvd: null },
  { id: 'vue', name: 'Vue', category: 'JavaScript', sample: '3.4.15', osv: { ecosystem: 'npm', package: 'vue' }, nvd: null },
  { id: 'angular', name: 'Angular', category: 'JavaScript', sample: '17.1.0', osv: { ecosystem: 'npm', package: '@angular/core' }, nvd: null },
  { id: 'svelte', name: 'Svelte', category: 'JavaScript', sample: '4.2.9', osv: { ecosystem: 'npm', package: 'svelte' }, nvd: null },
  { id: 'jquery', name: 'jQuery', category: 'JavaScript', sample: '3.7.1', osv: { ecosystem: 'npm', package: 'jquery' }, nvd: null },
  { id: 'lodash', name: 'Lodash', category: 'JavaScript', sample: '4.17.21', osv: { ecosystem: 'npm', package: 'lodash' }, nvd: null },
  { id: 'axios', name: 'Axios', category: 'JavaScript', sample: '1.6.7', osv: { ecosystem: 'npm', package: 'axios' }, nvd: null },
  { id: 'vite', name: 'Vite', category: 'JavaScript', sample: '5.0.12', osv: { ecosystem: 'npm', package: 'vite' }, nvd: null },
  { id: 'bootstrap', name: 'Bootstrap', category: 'JavaScript', sample: '5.3.2', osv: { ecosystem: 'npm', package: 'bootstrap' }, nvd: null },
  { id: 'tailwindcss', name: 'Tailwind CSS', category: 'JavaScript', sample: '3.4.1', osv: { ecosystem: 'npm', package: 'tailwindcss' }, nvd: null },
  { id: 'next-auth', name: 'NextAuth.js', category: 'JavaScript', sample: '4.24.5', osv: { ecosystem: 'npm', package: 'next-auth' }, nvd: null },
  { id: 'strapi', name: 'Strapi', category: 'JavaScript', sample: '4.15.5', osv: { ecosystem: 'npm', package: '@strapi/strapi' }, nvd: null },
  { id: 'prisma', name: 'Prisma', category: 'JavaScript', sample: '5.8.1', osv: { ecosystem: 'npm', package: 'prisma' }, nvd: null },
  { id: 'three', name: 'three.js', category: 'JavaScript', sample: '0.187.0', osv: { ecosystem: 'npm', package: 'three' }, nvd: null },
  { id: 'react-three-fiber', name: 'react-three-fiber', category: 'JavaScript', sample: '9.8.2', osv: { ecosystem: 'npm', package: '@react-three/fiber' }, nvd: null },
  { id: 'framer-motion', name: 'Framer Motion', category: 'JavaScript', sample: '15.0.2', osv: { ecosystem: 'npm', package: 'framer-motion' }, nvd: null },
  { id: 'socketio', name: 'Socket.IO', category: 'JavaScript', sample: '4.7.4', osv: { ecosystem: 'npm', package: 'socket.io' }, nvd: null },

  // --- python packages -------------------------------------------------------
  { id: 'django', name: 'Django', category: 'Python', sample: '4.2.10', osv: { ecosystem: 'PyPI', package: 'django' }, nvd: null },
  { id: 'flask', name: 'Flask', category: 'Python', sample: '3.0.1', osv: { ecosystem: 'PyPI', package: 'flask' }, nvd: null },
  { id: 'fastapi', name: 'FastAPI', category: 'Python', sample: '0.109.0', osv: { ecosystem: 'PyPI', package: 'fastapi' }, nvd: null },
  { id: 'djangorestframework', name: 'Django REST Framework', category: 'Python', sample: '3.14.0', osv: { ecosystem: 'PyPI', package: 'djangorestframework' }, nvd: null },
  { id: 'requests', name: 'requests', category: 'Python', sample: '2.31.0', osv: { ecosystem: 'PyPI', package: 'requests' }, nvd: null },
  { id: 'pillow', name: 'Pillow', category: 'Python', sample: '10.2.0', osv: { ecosystem: 'PyPI', package: 'pillow' }, nvd: null },
  { id: 'jinja2', name: 'Jinja2', category: 'Python', sample: '3.1.3', osv: { ecosystem: 'PyPI', package: 'jinja2' }, nvd: null },
  { id: 'sqlalchemy', name: 'SQLAlchemy', category: 'Python', sample: '2.0.25', osv: { ecosystem: 'PyPI', package: 'sqlalchemy' }, nvd: null },
  { id: 'uvicorn', name: 'uvicorn', category: 'Python', sample: '0.32.0', osv: { ecosystem: 'PyPI', package: 'uvicorn' }, nvd: null },
  { id: 'httpx', name: 'httpx', category: 'Python', sample: '0.27.2', osv: { ecosystem: 'PyPI', package: 'httpx' }, nvd: null },
  { id: 'python-multipart', name: 'python-multipart', category: 'Python', sample: '0.0.9', osv: { ecosystem: 'PyPI', package: 'python-multipart' }, nvd: null },
  { id: 'reportlab', name: 'ReportLab', category: 'Python', sample: '4.2.2', osv: { ecosystem: 'PyPI', package: 'reportlab' }, nvd: null },
  { id: 'numpy', name: 'NumPy', category: 'Python', sample: '1.26.3', osv: { ecosystem: 'PyPI', package: 'numpy' }, nvd: null },

  // --- other package ecosystems ---------------------------------------------
  { id: 'laravel', name: 'Laravel', category: 'PHP package', sample: '10.43.0', osv: { ecosystem: 'Packagist', package: 'laravel/framework' }, nvd: null },
  { id: 'symfony', name: 'Symfony HttpKernel', category: 'PHP package', sample: '7.0.3', osv: { ecosystem: 'Packagist', package: 'symfony/http-kernel' }, nvd: null },
  { id: 'rails', name: 'Ruby on Rails', category: 'Ruby package', sample: '7.1.3', osv: { ecosystem: 'RubyGems', package: 'rails' }, nvd: null },
  { id: 'spring-boot', name: 'Spring Boot', category: 'Java package', sample: '3.2.2', osv: { ecosystem: 'Maven', package: 'org.springframework.boot:spring-boot' }, nvd: null },
  { id: 'log4j', name: 'Log4j', category: 'Java package', sample: '2.20.0', osv: { ecosystem: 'Maven', package: 'org.apache.logging.log4j:log4j-core' }, nvd: null },
  { id: 'newtonsoft-json', name: 'Newtonsoft.Json', category: '.NET package', sample: '13.0.3', osv: { ecosystem: 'NuGet', package: 'Newtonsoft.Json' }, nvd: null },

  // --- CMS / e-commerce ------------------------------------------------------
  { id: 'wordpress', name: 'WordPress', category: 'CMS', sample: '6.4.2', osv: null, nvd: { keyword: 'WordPress', cpe: { vendor: 'wordpress', product: 'wordpress' }, requireSubject: ['wordpress'] } },
  { id: 'drupal', name: 'Drupal', category: 'CMS', sample: '10.2.2', osv: null, nvd: { keyword: 'Drupal', cpe: { vendor: 'drupal', product: 'drupal' }, requireSubject: ['drupal'] } },
  { id: 'joomla', name: 'Joomla', category: 'CMS', sample: '5.0.2', osv: null, nvd: { keyword: 'Joomla', cpe: { vendor: 'joomla', product: 'joomla' }, requireSubject: ['joomla'] } },
  { id: 'magento', name: 'Magento / Adobe Commerce', category: 'CMS', sample: '2.4.6', osv: null, nvd: { keyword: 'Magento', cpe: { vendor: 'adobe', product: 'commerce' }, requireSubject: ['magento', 'adobe commerce'] } },
  { id: 'ghost', name: 'Ghost', category: 'CMS', sample: '5.78.0', osv: { ecosystem: 'npm', package: 'ghost' }, nvd: null },

  // --- databases / caches ----------------------------------------------------
  { id: 'postgresql', name: 'PostgreSQL', category: 'Database', sample: '16.1', osv: null, nvd: { keyword: 'PostgreSQL', cpe: { vendor: 'postgresql', product: 'postgresql' }, requireSubject: ['postgresql', 'postgres'] } },
  { id: 'mysql', name: 'MySQL', category: 'Database', sample: '8.0.35', osv: null, nvd: { keyword: 'MySQL', cpe: { vendor: 'oracle', product: 'mysql' }, requireSubject: ['mysql'] } },
  { id: 'mariadb', name: 'MariaDB', category: 'Database', sample: '10.11.6', osv: null, nvd: { keyword: 'MariaDB', cpe: { vendor: 'mariadb', product: 'mariadb' }, requireSubject: ['mariadb'] } },
  { id: 'mongodb', name: 'MongoDB', category: 'Database', sample: '7.0.5', osv: null, nvd: { keyword: 'MongoDB', cpe: { vendor: 'mongodb', product: 'mongodb' }, requireSubject: ['mongodb'] } },
  { id: 'redis', name: 'Redis', category: 'Database', sample: '7.2.4', osv: null, nvd: { keyword: 'Redis', cpe: { vendor: 'redis', product: 'redis' }, requireSubject: ['redis'] } },
  { id: 'elasticsearch', name: 'Elasticsearch', category: 'Database', sample: '8.12.0', osv: null, nvd: { keyword: 'Elasticsearch', cpe: { vendor: 'elastic', product: 'elasticsearch' }, requireSubject: ['elasticsearch'] } },
  { id: 'sqlite', name: 'SQLite', category: 'Database', sample: '3.45.0', osv: null, nvd: { keyword: 'SQLite', cpe: { vendor: 'sqlite', product: 'sqlite' }, requireSubject: ['sqlite'] } },

  // --- infrastructure --------------------------------------------------------
  { id: 'docker', name: 'Docker Engine', category: 'Infrastructure', sample: '24.0.7', osv: null, nvd: { keyword: 'Docker Engine', cpe: { vendor: 'docker', product: 'docker' }, requireSubject: ['docker'] } },
  { id: 'kubernetes', name: 'Kubernetes', category: 'Infrastructure', sample: '1.29.1', osv: null, nvd: { keyword: 'Kubernetes', cpe: { vendor: 'kubernetes', product: 'kubernetes' }, requireSubject: ['kubernetes', 'kube-apiserver', 'kubelet'] } },
  { id: 'openssl', name: 'OpenSSL', category: 'Infrastructure', sample: '3.0.12', osv: null, nvd: { keyword: 'OpenSSL', cpe: { vendor: 'openssl', product: 'openssl' }, requireSubject: ['openssl'] } },
  { id: 'openssh', name: 'OpenSSH', category: 'Infrastructure', sample: '9.6', osv: null, nvd: { keyword: 'OpenSSH', cpe: { vendor: 'openbsd', product: 'openssh' }, requireSubject: ['openssh'] } },
  { id: 'samba', name: 'Samba', category: 'Infrastructure', sample: '4.19.4', osv: null, nvd: { keyword: 'Samba', cpe: { vendor: 'samba', product: 'samba' }, requireSubject: ['samba'] } },
  { id: 'tomcat', name: 'Apache Tomcat', category: 'Infrastructure', sample: '10.1.18', osv: null, nvd: { keyword: 'Apache Tomcat', cpe: { vendor: 'apache', product: 'tomcat' }, requireSubject: ['tomcat'] } },
  { id: 'jenkins', name: 'Jenkins', category: 'Infrastructure', sample: '2.440', osv: null, nvd: { keyword: 'Jenkins', cpe: { vendor: 'jenkins', product: 'jenkins' }, requireSubject: ['jenkins'] } },
  { id: 'gitlab', name: 'GitLab', category: 'Infrastructure', sample: '16.8.1', osv: null, nvd: { keyword: 'GitLab', cpe: { vendor: 'gitlab', product: 'gitlab' }, requireSubject: ['gitlab'] } },
  { id: 'grafana', name: 'Grafana', category: 'Infrastructure', sample: '10.3.1', osv: null, nvd: { keyword: 'Grafana', cpe: { vendor: 'grafana', product: 'grafana' }, requireSubject: ['grafana'] } },

  // --- operating systems -----------------------------------------------------
  { id: 'ubuntu', name: 'Ubuntu', category: 'Operating system', sample: '22.04', osv: null, nvd: { keyword: 'Ubuntu', cpe: { vendor: 'canonical', product: 'ubuntu_linux' }, requireSubject: ['ubuntu'] } },
  { id: 'debian', name: 'Debian', category: 'Operating system', sample: '12', osv: null, nvd: { keyword: 'Debian', cpe: { vendor: 'debian', product: 'debian_linux' }, requireSubject: ['debian'] } },
  { id: 'windows-server', name: 'Windows Server', category: 'Operating system', sample: '2022', osv: null, nvd: { keyword: 'Windows Server', cpe: { vendor: 'microsoft', product: 'windows_server' }, requireSubject: ['windows server', 'windows'] } },
  { id: 'alpine', name: 'Alpine Linux', category: 'Operating system', sample: '3.19', osv: null, nvd: { keyword: 'Alpine Linux', cpe: { vendor: 'alpinelinux', product: 'alpine_linux' }, requireSubject: ['alpine'] } },
];

const ALIASES = {
  postgres: 'postgresql',
  'node': 'nodejs',
  nodejs: 'nodejs',
  'node.js': 'nodejs',
  next: 'nextjs',
  'next.js': 'nextjs',
  wp: 'wordpress',
  'apache': 'apache-httpd',
  httpd: 'apache-httpd',
  mongo: 'mongodb',
  'react.js': 'react',
  rails: 'rails',
  'ruby on rails': 'rails',
  dotnet: 'dotnet',
  '.net': 'dotnet',
  k8s: 'kubernetes',
  'django rest': 'djangorestframework',
  drf: 'djangorestframework',
  tailwind: 'tailwindcss',
  'socket.io': 'socketio',
  'spring': 'spring-boot',
  'threejs': 'three',
  'three.js': 'three',
  'r3f': 'react-three-fiber',
  '@react-three/fiber': 'react-three-fiber',
  fiber: 'react-three-fiber',
  'framer motion': 'framer-motion',
  'motion': 'framer-motion',
  'ubuntu linux': 'ubuntu',
  'mariadb server': 'mariadb',
};

export const CATEGORY_ORDER = [
  'Web server',
  'Runtime',
  'JavaScript',
  'Python',
  'PHP package',
  'Ruby package',
  'Java package',
  '.NET package',
  'CMS',
  'Database',
  'Infrastructure',
  'Operating system',
];

export function findTech(idOrName) {
  if (!idOrName) return null;
  const key = String(idOrName).trim().toLowerCase();
  const direct = CATALOG.find((t) => t.id === key || t.name.toLowerCase() === key);
  if (direct) return direct;
  const alias = ALIASES[key];
  if (alias) return CATALOG.find((t) => t.id === alias) ?? null;
  return CATALOG.find((t) => t.id.startsWith(key) || t.name.toLowerCase().startsWith(key)) ?? null;
}

/** Free-text search over the catalog, used by the picker. */
export function searchCatalog(query, limit = 8) {
  const q = String(query ?? '').trim().toLowerCase();
  if (!q) return [];
  const scored = [];
  for (const tech of CATALOG) {
    const name = tech.name.toLowerCase();
    const aliasKeys = Object.keys(ALIASES).filter((a) => ALIASES[a] === tech.id);
    let score = 0;
    if (tech.id === q || name === q) score = 100;
    else if (name.startsWith(q) || tech.id.startsWith(q)) score = 80;
    else if (aliasKeys.some((a) => a === q)) score = 90;
    else if (name.includes(q) || tech.id.includes(q)) score = 60;
    else if (aliasKeys.some((a) => a.includes(q))) score = 50;
    else if (tech.category.toLowerCase().includes(q)) score = 20;
    if (score > 0) scored.push({ tech, score });
  }
  return scored
    .sort((a, b) => b.score - a.score || a.tech.name.localeCompare(b.tech.name))
    .slice(0, limit)
    .map((s) => s.tech);
}

/** Starter stacks shown on the landing screen. */
export const PRESETS = [
  {
    id: 'node-saas',
    name: 'Node + React SaaS',
    stack: ['nodejs@20.11.0', 'react@18.2.0', 'nextjs@14.1.0', 'postgresql@16.1', 'nginx@1.24.0', 'docker@24.0.7'],
  },
  {
    id: 'wordpress-site',
    name: 'WordPress site',
    stack: ['wordpress@6.4.2', 'php@8.2.15', 'mysql@8.0.35', 'apache-httpd@2.4.58', 'ubuntu@22.04'],
  },
  {
    id: 'django-api',
    name: 'Django API',
    stack: ['python@3.11.8', 'django@4.2.10', 'djangorestframework@3.14.0', 'postgresql@16.1', 'redis@7.2.4', 'nginx@1.24.0'],
  },
  {
    id: 'own-stack',
    name: 'Our own stack',
    stack: [
      'nodejs@22.23.5',
      'react@19.3.1',
      'vite@8.4.2',
      'three@0.187.0',
      '@react-three/fiber@9.8.2',
      'framer-motion@15.0.2',
      'python@3.11',
      'fastapi@0.115.0',
      'uvicorn@0.30.6',
      'jinja2@3.1.4',
      'httpx@0.27.2',
      'python-multipart@0.0.9',
      'reportlab@4.2.2',
      'postgresql@16',
    ],
  },
  {
    id: 'laravel-shop',
    name: 'Laravel shop',
    stack: ['php@8.2.15', 'laravel@10.43.0', 'mysql@8.0.35', 'nginx@1.24.0', 'ubuntu@22.04'],
  },
];

/** Split "nginx@1.24" or "@react-three/fiber@9.8.2" into name and version. */
export function splitEntry(part) {
  const raw = String(part ?? '').trim();
  const at = raw.lastIndexOf('@');
  if (at > 0) {
    const name = raw.slice(0, at);
    const version = raw.slice(at + 1);
    if (/^\d/.test(version)) return { name, version };
  }
  return { name: raw, version: null };
}

/** Parse "nginx@1.24, wordpress@6.4.2" or ["nginx@1.24"] into [{tech, version}]. */
export function parseStack(input) {
  const parts = Array.isArray(input)
    ? input
    : String(input ?? '')
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean);

  const out = [];
  const unknown = [];
  for (const part of parts) {
    const { name, version } = splitEntry(part);
    const tech = findTech(name);
    if (!tech) {
      unknown.push(String(part).trim());
      continue;
    }
    if (out.some((s) => s.tech.id === tech.id)) continue;
    out.push({ tech, version: version || null });
  }
  return { stack: out, unknown };
}
