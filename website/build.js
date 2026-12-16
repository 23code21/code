const fs = require('fs');
const path = require('path');

// Build script for Cloudflare Pages
// Processes HTML templates with i18n and copies to public/

const PAGES = [
  'index',      // Home
  'pricing',    // Pricing
  'features',   // Features
  'docs',       // Documentation
  'login',      // Login/Auth
  'checkout',   // Checkout (card + crypto)
  'account',    // Account/security settings
  'dashboard',  // User Dashboard
  'admin',      // Admin Dashboard
  'legal',       // Legal (Privacy, Terms, DPA)
  'benchmarks'   // Benchmarks (starter suite)
];

const LANGS = ['en', 'de', 'es', 'fr', 'pt', 'ja'];
const DEFAULT_LANG = 'en';

const I18N = {
  en: {
    nav: { home: 'Home', pricing: 'Pricing', features: 'Features', docs: 'Docs', login: 'Login', dashboard: 'Dashboard' },
    hero: { title: 'code — Local-first autonomous engineering OS', subtitle: 'Your code. Your infrastructure. Your data.' },
    cta: { primary: 'Download for free', secondary: 'View on GitHub' },
    pricing: { free: 'Free', starter: 'Starter', pro: 'Pro', power: 'Power', builder: 'Builder', enterprise: 'Enterprise', ultimate: 'Ultimate', plusPlusPlus: '+++', plusPlus: '++', plus: '+' },
    features: { title: 'Features', subtitle: 'Everything you need to ship faster' },
    auth: { title: 'Sign in to code', google: 'Continue with Google', email: 'Or continue with email' },
    dashboard: { title: 'Dashboard', usage: 'Usage', billing: 'Billing', team: 'Team', settings: 'Settings' },
    admin: { title: 'Admin', users: 'Users', revenue: 'Revenue', teams: 'Teams' },
    legal: { privacy: 'Privacy Policy', terms: 'Terms of Service', dpa: 'Data Processing Agreement' },
    footer: { madeBy: 'Made by Paweł Walawski', github: 'GitHub', twitter: 'Twitter', discord: 'Discord' }
  },
  de: {
    nav: { home: 'Start', pricing: 'Preise', features: 'Funktionen', docs: 'Dokumentation', login: 'Anmelden', dashboard: 'Dashboard' },
    hero: { title: 'code — Lokales, autonomes Engineering-OS', subtitle: 'Dein Code. Deine Infrastruktur. Deine Daten.' },
    cta: { primary: 'Kostenlos herunterladen', secondary: 'Auf GitHub ansehen' },
    pricing: { free: 'Kostenlos', starter: 'Starter', pro: 'Pro', power: 'Power', builder: 'Builder', enterprise: 'Enterprise', ultimate: 'Ultimate', plusPlusPlus: '+++', plusPlus: '++', plus: '+' },
    features: { title: 'Funktionen', subtitle: 'Alles, was du brauchst, um schneller zu shippen' },
    auth: { title: 'Bei code anmelden', google: 'Mit Google fortfahren', email: 'Oder mit E-Mail fortfahren' },
    dashboard: { title: 'Dashboard', usage: 'Nutzung', billing: 'Abrechnung', team: 'Team', settings: 'Einstellungen' },
    admin: { title: 'Admin', users: 'Nutzer', revenue: 'Umsatz', teams: 'Teams' },
    legal: { privacy: 'Datenschutz', terms: 'Nutzungsbedingungen', dpa: 'Datenverarbeitungsvertrag' },
    footer: { madeBy: 'Made by Paweł Walawski', github: 'GitHub', twitter: 'Twitter', discord: 'Discord' }
  },
  es: {
    nav: { home: 'Inicio', pricing: 'Precios', features: 'Características', docs: 'Docs', login: 'Entrar', dashboard: 'Panel' },
    hero: { title: 'code — OS de ingeniería autónomo local-first', subtitle: 'Tu código. Tu infraestructura. Tus datos.' },
    cta: { primary: 'Descargar gratis', secondary: 'Ver en GitHub' },
    pricing: { free: 'Gratis', starter: 'Starter', pro: 'Pro', power: 'Power', builder: 'Builder', enterprise: 'Enterprise', ultimate: 'Ultimate', plusPlusPlus: '+++', plusPlus: '++', plus: '+' },
    features: { title: 'Características', subtitle: 'Todo lo que necesitas para deployar más rápido' },
    auth: { title: 'Iniciar sesión en code', google: 'Continuar con Google', email: 'O continuar con email' },
    dashboard: { title: 'Panel', usage: 'Uso', billing: 'Facturación', team: 'Equipo', settings: 'Ajustes' },
    admin: { title: 'Admin', users: 'Usuarios', revenue: 'Ingresos', teams: 'Equipos' },
    legal: { privacy: 'Política de Privacidad', terms: 'Términos de Servicio', dpa: 'Acuerdo de Procesamiento de Datos' },
    footer: { madeBy: 'Made by Paweł Walawski', github: 'GitHub', twitter: 'Twitter', discord: 'Discord' }
  },
  fr: {
    nav: { home: 'Accueil', pricing: 'Tarifs', features: 'Fonctionnalités', docs: 'Docs', login: 'Connexion', dashboard: 'Tableau de bord' },
    hero: { title: 'code — OS d\'ingénierie autonome local-first', subtitle: 'Ton code. Ton infrastructure. Tes données.' },
    cta: { primary: 'Télécharger gratuitement', secondary: 'Voir sur GitHub' },
    pricing: { free: 'Gratuit', starter: 'Starter', pro: 'Pro', power: 'Power', builder: 'Builder', enterprise: 'Enterprise', ultimate: 'Ultimate', plusPlusPlus: '+++', plusPlus: '++', plus: '+' },
    features: { title: 'Fonctionnalités', subtitle: 'Tout ce qu\'il faut pour shipper plus vite' },
    auth: { title: 'Se connecter à code', google: 'Continuer avec Google', email: 'Ou continuer avec email' },
    dashboard: { title: 'Tableau de bord', usage: 'Utilisation', billing: 'Facturation', team: 'Équipe', settings: 'Paramètres' },
    admin: { title: 'Admin', users: 'Utilisateurs', revenue: 'Revenus', teams: 'Équipes' },
    legal: { privacy: 'Politique de Confidentialité', terms: 'Conditions d\'Utilisation', dpa: 'Accord de Traitement des Données' },
    footer: { madeBy: 'Made by Paweł Walawski', github: 'GitHub', twitter: 'Twitter', discord: 'Discord' }
  },
  pt: {
    nav: { home: 'Início', pricing: 'Preços', features: 'Recursos', docs: 'Docs', login: 'Entrar', dashboard: 'Painel' },
    hero: { title: 'code — OS de engenharia autônomo local-first', subtitle: 'Seu código. Sua infraestrutura. Seus dados.' },
    cta: { primary: 'Baixar grátis', secondary: 'Ver no GitHub' },
    pricing: { free: 'Grátis', starter: 'Starter', pro: 'Pro', power: 'Power', builder: 'Builder', enterprise: 'Enterprise', ultimate: 'Ultimate', plusPlusPlus: '+++', plusPlus: '++', plus: '+' },
    features: { title: 'Recursos', subtitle: 'Tudo que você precisa para deployar mais rápido' },
    auth: { title: 'Entrar no code', google: 'Continuar com Google', email: 'Ou continuar com email' },
    dashboard: { title: 'Painel', usage: 'Uso', billing: 'Faturamento', team: 'Equipe', settings: 'Configurações' },
    admin: { title: 'Admin', users: 'Usuários', revenue: 'Receita', teams: 'Equipes' },
    legal: { privacy: 'Política de Privacidade', terms: 'Termos de Serviço', dpa: 'Acordo de Processamento de Dados' },
    footer: { madeBy: 'Made by Paweł Walawski', github: 'GitHub', twitter: 'Twitter', discord: 'Discord' }
  },
  ja: {
    nav: { home: 'ホーム', pricing: '料金', features: '機能', docs: 'ドキュメント', login: 'ログイン', dashboard: 'ダッシュボード' },
    hero: { title: 'code — ローカルファーストな自律型エンジニアリングOS', subtitle: 'あなたのコード。あなたのインフラ。あなたのデータ。' },
    cta: { primary: '無料でダウンロード', secondary: 'GitHubで見る' },
    pricing: { free: '無料', starter: 'Starter', pro: 'Pro', power: 'Power', builder: 'Builder', enterprise: 'Enterprise', ultimate: 'Ultimate', plusPlusPlus: '+++', plusPlus: '++', plus: '+' },
    features: { title: '機能', subtitle: 'より速くリリースするために必要なすべて' },
    auth: { title: 'codeにサインイン', google: 'Googleで続行', email: 'またはメールで続行' },
    dashboard: { title: 'ダッシュボード', usage: '使用量', billing: '請求', team: 'チーム', settings: '設定' },
    admin: { title: '管理', users: 'ユーザー', revenue: '収益', teams: 'チーム' },
    legal: { privacy: 'プライバシーポリシー', terms: '利用規約', dpa: 'データ処理契約' },
    footer: { madeBy: 'Made by Paweł Walawski', github: 'GitHub', twitter: 'Twitter', discord: 'Discord' }
  }
};

function t(lang, key) {
  const keys = key.split('.');
  let obj = I18N[lang] || I18N[DEFAULT_LANG];
  for (const k of keys) {
    if (!obj) return key;
    obj = obj[k];
  }
  return obj || key;
}

function renderTemplate(template, lang) {
  return template.replace(/\{\{t\(['"]([^'"]+)['"]\)\}\}/g, (_, key) => t(lang, key));
}

function buildPage(pageName) {
  const templatePath = path.join(__dirname, 'src', 'pages', `${pageName}.html`);
  if (!fs.existsSync(templatePath)) {
    console.warn(`Template not found: ${templatePath}`);
    return;
  }
  
  const template = fs.readFileSync(templatePath, 'utf8');
  
  for (const lang of LANGS) {
    const outDir = lang === DEFAULT_LANG 
      ? path.join(__dirname, 'public')
      : path.join(__dirname, 'public', lang);
    
    if (!fs.existsSync(outDir)) {
      fs.mkdirSync(outDir, { recursive: true });
    }
    
    const html = renderTemplate(template, lang);
    const outFile = path.join(outDir, pageName === 'index' ? 'index.html' : `${pageName}.html`);
    fs.writeFileSync(outFile, html);
    console.log(`Built: ${outFile}`);
  }
}

// Copy static assets
function copyAssets() {
  const srcDir = path.join(__dirname, 'public');
  const destDir = path.join(__dirname, 'public');
  
  // Copy CSS, JS, images from src/assets if exists
  const assetsSrc = path.join(__dirname, 'src', 'assets');
  if (fs.existsSync(assetsSrc)) {
    copyRecursive(assetsSrc, path.join(__dirname, 'public'));
  }

  // Copy styles and scripts (auth pages)
  const stylesSrc = path.join(__dirname, 'src', 'styles');
  if (fs.existsSync(stylesSrc)) {
    copyRecursive(stylesSrc, path.join(__dirname, 'public', 'styles'));
  }
  const jsSrc = path.join(__dirname, 'src', 'js');
  if (fs.existsSync(jsSrc)) {
    copyRecursive(jsSrc, path.join(__dirname, 'public', 'js'));
  }
  
  // Copy functions
  const functionsSrc = path.join(__dirname, 'functions');
  const functionsDest = path.join(__dirname, 'public', 'functions');
  if (fs.existsSync(functionsSrc)) {
    copyRecursive(functionsSrc, functionsDest);
  }
}

function copyRecursive(src, dest) {
  if (!fs.existsSync(dest)) fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

// Main build
console.log('Building code website...');
for (const page of PAGES) {
  buildPage(page);
}
copyAssets();
console.log('Build complete!');