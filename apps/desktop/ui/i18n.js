// i18n.js — code UI translations.
// Supported languages: en, de, es, fr, pt, ja
// Add new languages by adding a new entry to `translations`.

const translations = {
  en: {
    // Navigation
    "nav.new_chat": "New chat",
    "nav.chat": "Chat",
    "nav.studios": "code Studios",
    "nav.ai_studio": "AI Studio",
    "nav.projects": "Projects",
    "nav.history": "Chats",
    "nav.agents": "Agents",
    "nav.appearance": "Appearance",
    "nav.settings": "Settings",

    // Chat view
    "chat.welcome_title": "What should code build?",
    "chat.welcome_sub": "Pick a folder, choose a model, and describe the task. Everything stays on this machine.",
    "chat.placeholder": "Describe the task",
    "chat.send": "Send",
    "chat.dictate": "Dictate",
    "chat.attach": "Add files or connect an app",

    // Model picker
    "model.title": "Choose a model",
    "model.search": "Search models",
    "model.free": "Free",
    "model.cloud": "Cloud",
    "model.local": "Local",
    "model.subscriber": "Subscriber",

    // Working strength
    "effort.title": "Working strength",
    "effort.sub": "How hard code works on this chat",
    "effort.minimal": "Minimal",
    "effort.light": "Light",
    "effort.balanced": "Balanced",
    "effort.deep": "Deep",
    "effort.max": "Max",

    // Footer
    "foot.workspace": "No folder",
    "foot.rights": "Standard",
    "foot.credits": "Credits",

    // Account panel
    "account.title": "Account",
    "account.sub": "Manage your profile, billing, and preferences",
    "account.name": "Name",
    "account.avatar": "Avatar",
    "account.language": "Language",
    "account.lang_en": "English",
    "account.lang_de": "Deutsch",
    "account.lang_es": "Español",
    "account.lang_fr": "Français",
    "account.lang_pt": "Português",
    "account.lang_ja": "日本語",
    "account.update_available": "Update available",
    "account.login": "Sign in",
    "account.logout": "Sign out",
    "account.close": "Close",

    // Auth modal
    "auth.welcome": "Welcome to code",
    "auth.note": "Sign in to buy credits, save your name, and link devices.",
    "auth.tab_login": "Sign in",
    "auth.tab_register": "Register",
    "auth.email": "Email",
    "auth.password": "Password",
    "auth.name": "Your name",
    "auth.login_btn": "Sign in",
    "auth.register_btn": "Create account",
    "auth.cancel": "Cancel",
    "auth.or": "or continue with",
    "auth.terms": "By continuing you agree to the Terms of Service and Privacy Policy.",

    // Settings
    "settings.title": "Settings",
    "settings.memory": "Global Memory",
    "settings.memory_desc": "Memories saved here apply to all agents and projects.",
    "settings.memory_placeholder": "Add a memory...",
    "settings.save": "Save",
    "settings.cancel": "Cancel",
    "settings.language_changed": "Language updated.",

    // Billing
    "billing.title": "Billing",
    "billing.credits": "Credits",
    "billing.subscriptions": "Subscriptions",
    "billing.free_tier": "Free Tier",
    "billing.daily_limit": "Daily limit",
    "billing.usage": "Usage",
    "billing.upgrade": "Upgrade",
    "billing.manage": "Manage subscription",

    // Errors
    "error.generic": "Something went wrong",
    "error.network": "Network error",
    "error.auth_required": "Authentication required",

    // Common
    "common.ok": "OK",
    "common.cancel": "Cancel",
    "common.save": "Save",
    "common.close": "Close",
    "common.loading": "Loading...",
    "common.retry": "Retry",

    // Dialogs & auth (English fallback source for every language)
    "palette.search": "Search actions",
    "consent.title": "Approval",
    "consent.deny": "Deny",
    "consent.allow": "Allow",
    "vault.title": "Unlock",
    "vault.master_password": "Master password",
    "vault.repeat_password": "Repeat the password",
    "vault.unlock": "Unlock",
    "clone.title": "Clone a repository",
    "clone.github_url": "GitHub URL",
    "clone.clone": "Clone",
    "project.title": "New project",
    "project.choose_kind": "Start by choosing what this project is for. Everything below adapts to it.",
    "project.kind_chat": "Chat",
    "project.chat_desc": "Talk to code, build and write",
    "project.kind_studios": "code Studios",
    "project.studios_desc": "Generate video with the studio models",
    "project.name": "Project name",
    "project.choose_folder": "Choose a folder",
    "project.clone_github": "Clone from GitHub",
    "project.name_place": "A project is a name and a place. Choose what you want to build with it.",
    "project.create": "Create",
    "server.title": "Connect a server",
    "server.name": "Name",
    "server.command": "Command",
    "server.args": "Arguments (one per line)",
    "server.env": "Environment (KEY=VALUE per line)",
    "server.connect": "Connect",
    "chat.drop_hint": "You can also drop files straight into the chat.",
    "auth.edit_name": "Change name",
    "auth.link_account": "Link account",
    "auth.google": "Google",
    "auth.x": "X",
    "auth.telegram": "Telegram",
    "auth.discord": "Discord",
    "auth.github": "GitHub",
    "auth.apple": "Apple",
  },
  de: {
    "nav.new_chat": "Neuer Chat",
    "nav.chat": "Chat",
    "nav.studios": "code Studios",
    "nav.ai_studio": "AI Studio",
    "nav.projects": "Projekte",
    "nav.history": "Chats",
    "nav.agents": "Agenten",
    "nav.appearance": "Erscheinungsbild",
    "nav.settings": "Einstellungen",

    "chat.welcome_title": "Was soll code bauen?",
    "chat.welcome_sub": "Ordner wählen, Modell wählen, Aufgabe beschreiben. Alles bleibt auf diesem Gerät.",
    "chat.placeholder": "Aufgabe beschreiben",
    "chat.send": "Senden",
    "chat.dictate": "Diktieren",
    "chat.attach": "Dateien hinzufügen oder App verbinden",

    "model.title": "Modell wählen",
    "model.search": "Modelle suchen",
    "model.free": "Kostenlos",
    "model.cloud": "Cloud",
    "model.local": "Lokal",
    "model.subscriber": "Abonnent",

    "effort.title": "Arbeitsstärke",
    "effort.sub": "Wie intensiv code an diesem Chat arbeitet",
    "effort.minimal": "Minimal",
    "effort.light": "Leicht",
    "effort.balanced": "Ausgewogen",
    "effort.deep": "Tief",
    "effort.max": "Maximum",

    "foot.workspace": "Kein Ordner",
    "foot.rights": "Standard",
    "foot.credits": "Credits",

    "account.title": "Konto",
    "account.sub": "Profil, Abrechnung und Einstellungen verwalten",
    "account.name": "Name",
    "account.avatar": "Avatar",
    "account.language": "Sprache",
    "account.update_available": "Update verfügbar",
    "account.login": "Anmelden",
    "account.logout": "Abmelden",
    "account.close": "Schließen",

    "auth.welcome": "Willkommen bei code",
    "auth.note": "Melde dich an, um Credits zu kaufen, deinen Namen zu speichern und Geräte zu verknüpfen.",
    "auth.tab_login": "Anmelden",
    "auth.tab_register": "Registrieren",
    "auth.email": "E-Mail",
    "auth.password": "Passwort",
    "auth.name": "Dein Name",
    "auth.login_btn": "Anmelden",
    "auth.register_btn": "Konto erstellen",
    "auth.cancel": "Abbrechen",
    "auth.or": "oder direkt mit",
    "auth.terms": "Mit dem Fortfahren stimmst du den Nutzungsbedingungen und der Datenschutzerklärung zu.",

    "settings.title": "Einstellungen",
    "settings.memory": "Globales Gedächtnis",
    "settings.memory_desc": "Hier gespeicherte Erinnerungen gelten für alle Agenten und Projekte.",
    "settings.memory_placeholder": "Erinnerung hinzufügen...",
    "settings.save": "Speichern",
    "settings.cancel": "Abbrechen",

    "billing.title": "Abrechnung",
    "billing.credits": "Credits",
    "billing.subscriptions": "Abos",
    "billing.free_tier": "Kostenloser Tarif",
    "billing.daily_limit": "Tägliches Limit",
    "billing.usage": "Nutzung",
    "billing.upgrade": "Upgrade",
    "billing.manage": "Abo verwalten",

    "error.generic": "Ein Fehler ist aufgetreten",
    "error.network": "Netzwerkfehler",
    "error.auth_required": "Anmeldung erforderlich",

    "common.ok": "OK",
    "common.cancel": "Abbrechen",
    "common.save": "Speichern",
    "common.close": "Schließen",
    "common.loading": "Lädt...",
    "common.retry": "Erneut versuchen",
  },
  es: {
    "nav.new_chat": "Nuevo chat",
    "nav.chat": "Chat",
    "nav.studios": "code Studios",
    "nav.ai_studio": "AI Studio",
    "nav.projects": "Proyectos",
    "nav.history": "Chats",
    "nav.agents": "Agentes",
    "nav.appearance": "Apariencia",
    "nav.settings": "Ajustes",

    "chat.welcome_title": "¿Qué debería construir code?",
    "chat.welcome_sub": "Elige una carpeta, elige un modelo y describe la tarea. Todo queda en este dispositivo.",
    "chat.placeholder": "Describe la tarea",
    "chat.send": "Enviar",
    "chat.dictate": "Dictar",
    "chat.attach": "Añadir archivos o conectar app",

    "model.title": "Elegir modelo",
    "model.search": "Buscar modelos",
    "model.free": "Gratis",
    "model.cloud": "Nube",
    "model.local": "Local",
    "model.subscriber": "Suscriptor",

    "effort.title": "Intensidad de trabajo",
    "effort.sub": "Qué tan duro trabaja code en este chat",
    "effort.minimal": "Mínimo",
    "effort.light": "Ligero",
    "effort.balanced": "Equilibrado",
    "effort.deep": "Profundo",
    "effort.max": "Máximo",

    "foot.workspace": "Sin carpeta",
    "foot.rights": "Estándar",
    "foot.credits": "Créditos",

    "account.title": "Cuenta",
    "account.sub": "Gestiona tu perfil, facturación y preferencias",
    "account.name": "Nombre",
    "account.avatar": "Avatar",
    "account.language": "Idioma",
    "account.lang_en": "English",
    "account.lang_de": "Deutsch",
    "account.lang_es": "Español",
    "account.lang_fr": "Français",
    "account.lang_pt": "Português",
    "account.lang_ja": "日本語",
    "account.update_available": "Actualización disponible",
    "account.login": "Iniciar sesión",
    "account.logout": "Cerrar sesión",
    "account.close": "Cerrar",

    "auth.welcome": "Bienvenido a code",
    "auth.note": "Inicia sesión para comprar créditos, guardar tu nombre y vincular dispositivos.",
    "auth.tab_login": "Iniciar sesión",
    "auth.tab_register": "Registrarse",
    "auth.email": "Correo",
    "auth.password": "Contraseña",
    "auth.name": "Tu nombre",
    "auth.login_btn": "Iniciar sesión",
    "auth.register_btn": "Crear cuenta",
    "auth.cancel": "Cancelar",
    "auth.or": "o continuar con",
    "auth.terms": "Al continuar aceptas los Términos de Servicio y la Política de Privacidad.",

    "settings.title": "Ajustes",
    "settings.memory": "Memoria Global",
    "settings.memory_desc": "Los recuerdos guardados aquí aplican a todos los agentes y proyectos.",
    "settings.memory_placeholder": "Añadir un recuerdo...",
    "settings.save": "Guardar",
    "settings.cancel": "Cancelar",

    "billing.title": "Facturación",
    "billing.credits": "Créditos",
    "billing.subscriptions": "Suscripciones",
    "billing.free_tier": "Nivel Gratis",
    "billing.daily_limit": "Límite diario",
    "billing.usage": "Uso",
    "billing.upgrade": "Actualizar",
    "billing.manage": "Gestionar suscripción",

    "error.generic": "Algo salió mal",
    "error.network": "Error de red",
    "error.auth_required": "Autenticación requerida",

    "common.ok": "OK",
    "common.cancel": "Cancelar",
    "common.save": "Guardar",
    "common.close": "Cerrar",
    "common.loading": "Cargando...",
    "common.retry": "Reintentar",
  },
  fr: {
    "nav.new_chat": "Nouveau chat",
    "nav.chat": "Chat",
    "nav.studios": "code Studios",
    "nav.ai_studio": "AI Studio",
    "nav.projects": "Projets",
    "nav.history": "Discussions",
    "nav.agents": "Agents",
    "nav.appearance": "Apparence",
    "nav.settings": "Réglages",

    "chat.welcome_title": "Que devrait construire code ?",
    "chat.welcome_sub": "Choisissez un dossier, un modèle, et décrivez la tâche. Tout reste sur cet appareil.",
    "chat.placeholder": "Décrivez la tâche",
    "chat.send": "Envoyer",
    "chat.dictate": "Dicter",
    "chat.attach": "Ajouter des fichiers ou connecter une app",

    "model.title": "Choisir un modèle",
    "model.search": "Rechercher des modèles",
    "model.free": "Gratuit",
    "model.cloud": "Cloud",
    "model.local": "Local",
    "model.subscriber": "Abonné",

    "effort.title": "Force de travail",
    "effort.sub": "À quel point code travaille sur ce chat",
    "effort.minimal": "Minimal",
    "effort.light": "Léger",
    "effort.balanced": "Équilibré",
    "effort.deep": "Profond",
    "effort.max": "Maximum",

    "foot.workspace": "Aucun dossier",
    "foot.rights": "Standard",
    "foot.credits": "Crédits",

    "account.title": "Compte",
    "account.sub": "Gérer votre profil, facturation et préférences",
    "account.name": "Nom",
    "account.avatar": "Avatar",
    "account.language": "Langue",
    "account.lang_en": "English",
    "account.lang_de": "Deutsch",
    "account.lang_es": "Español",
    "account.lang_fr": "Français",
    "account.lang_pt": "Português",
    "account.lang_ja": "日本語",
    "account.update_available": "Mise à jour disponible",
    "account.login": "Se connecter",
    "account.logout": "Se déconnecter",
    "account.close": "Fermer",

    "auth.welcome": "Bienvenue sur code",
    "auth.note": "Connectez-vous pour acheter des crédits, sauvegarder votre nom et lier vos appareils.",
    "auth.tab_login": "Se connecter",
    "auth.tab_register": "S'inscrire",
    "auth.email": "Email",
    "auth.password": "Mot de passe",
    "auth.name": "Votre nom",
    "auth.login_btn": "Se connecter",
    "auth.register_btn": "Créer un compte",
    "auth.cancel": "Annuler",
    "auth.or": "ou continuer avec",
    "auth.terms": "En continuant, vous acceptez les Conditions d'Utilisation et la Politique de Confidentialité.",

    "settings.title": "Réglages",
    "settings.memory": "Mémoire Globale",
    "settings.memory_desc": "Les souvenirs enregistrés ici s'appliquent à tous les agents et projets.",
    "settings.memory_placeholder": "Ajouter un souvenir...",
    "settings.save": "Enregistrer",
    "settings.cancel": "Annuler",

    "billing.title": "Facturation",
    "billing.credits": "Crédits",
    "billing.subscriptions": "Abonnements",
    "billing.free_tier": "Niveau Gratuit",
    "billing.daily_limit": "Limite quotidienne",
    "billing.usage": "Utilisation",
    "billing.upgrade": "Mettre à niveau",
    "billing.manage": "Gérer l'abonnement",

    "error.generic": "Quelque chose s'est mal passé",
    "error.network": "Erreur réseau",
    "error.auth_required": "Authentification requise",

    "common.ok": "OK",
    "common.cancel": "Annuler",
    "common.save": "Enregistrer",
    "common.close": "Fermer",
    "common.loading": "Chargement...",
    "common.retry": "Réessayer",
  },
pt: {
    "nav.new_chat": "Novo chat",
    "nav.chat": "Chat",
    "nav.studios": "code Studios",
    "nav.ai_studio": "AI Studio",
    "nav.projects": "Projetos",
    "nav.history": "Conversas",
    "nav.agents": "Agentes",
    "nav.appearance": "Aparência",
    "nav.settings": "Configurações",

    "chat.welcome_title": "O que o code deve construir?",
    "chat.welcome_sub": "Escolha uma pasta, escolha um modelo e descreva a tarefa. Tudo fica neste dispositivo.",
    "chat.placeholder": "Descreva a tarefa",
    "chat.send": "Enviar",
    "chat.dictate": "Ditar",
    "chat.attach": "Adicionar arquivos ou conectar app",

    "model.title": "Escolher modelo",
    "model.search": "Buscar modelos",
    "model.free": "Grátis",
    "model.cloud": "Nuvem",
    "model.local": "Local",
    "model.subscriber": "Assinante",

    "effort.title": "Intensidade de trabalho",
    "effort.sub": "Quão duro o code trabalha neste chat",
    "effort.minimal": "Mínimo",
    "effort.light": "Leve",
    "effort.balanced": "Equilibrado",
    "effort.deep": "Profundo",
    "effort.max": "Máximo",

    "foot.workspace": "Sem pasta",
    "foot.rights": "Padrão",
    "foot.credits": "Créditos",

    "account.title": "Conta",
    "account.sub": "Gerencie seu perfil, cobrança e preferências",
    "account.name": "Nome",
    "account.avatar": "Avatar",
    "account.language": "Idioma",
    "account.lang_en": "English",
    "account.lang_de": "Deutsch",
    "account.lang_es": "Español",
    "account.lang_fr": "Français",
    "account.lang_pt": "Português",
    "account.lang_ja": "日本語",
    "account.update_available": "Atualização disponível",
    "account.login": "Entrar",
    "account.logout": "Sair",
    "account.close": "Fechar",

    "auth.welcome": "Bem-vindo ao code",
    "auth.note": "Entre para comprar créditos, salvar seu nome e vincular dispositivos.",
    "auth.tab_login": "Entrar",
    "auth.tab_register": "Registrar",
    "auth.email": "Email",
    "auth.password": "Senha",
    "auth.name": "Seu nome",
    "auth.login_btn": "Entrar",
    "auth.register_btn": "Criar conta",
    "auth.cancel": "Cancelar",
    "auth.or": "ou continuar com",
    "auth.terms": "Ao continuar, você concorda com os Termos de Serviço e a Política de Privacidade.",
    "auth.edit_name": "Mudar nome",
    "auth.link_account": "Vincular conta",
    "auth.google": "Google",
    "auth.x": "X",
    "auth.telegram": "Telegram",
    "auth.discord": "Discord",
    "auth.github": "GitHub",
    "auth.apple": "Apple",

    "settings.title": "Settings",
    "settings.memory": "Global Memory",
    "settings.memory_desc": "Memories saved here apply to all agents and all projects.",
    "settings.memory_placeholder": "Add a memory...",
    "settings.save": "Save",
    "settings.cancel": "Cancel",

    "billing.title": "Billing",
    "billing.credits": "Credits",
    "billing.subscriptions": "Subscriptions",
    "billing.free_tier": "Free Tier",
    "billing.daily_limit": "Daily limit",
    "billing.usage": "Usage",
    "billing.upgrade": "Upgrade",
    "billing.manage": "Manage subscription",

    "palette.search": "Search actions",

    "consent.title": "Approval",
    "consent.deny": "Deny",
    "consent.allow": "Allow",

    "vault.title": "Unlock",
    "vault.master_password": "Master password",
    "vault.repeat_password": "Repeat the password",
    "vault.unlock": "Unlock",

    "clone.title": "Clone a repository",
    "clone.github_url": "GitHub URL",
    "clone.clone": "Clone",

    "project.title": "New project",
    "project.choose_kind": "Start by choosing what this project is for. Everything below adapts to it.",
    "project.kind_chat": "Chat",
    "project.chat_desc": "Talk to code, build and write",
    "project.kind_studios": "code Studios",
    "project.studios_desc": "Generate video with the studio models",
    "project.name": "Project name",
    "project.choose_folder": "Choose a folder",
    "project.clone_github": "Clone from GitHub",
    "project.name_place": "A project is a name and a place. Choose what you want to build with it.",
    "project.create": "Create",

    "server.title": "Connect a server",
    "server.name": "Name",
    "server.command": "Command",
    "server.args": "Arguments (one per line)",
    "server.env": "Environment (KEY=VALUE per line)",
    "server.connect": "Connect",

    "chat.drop_hint": "You can also drop files straight into the chat.",

    "error.generic": "Something went wrong",
    "error.network": "Network error",
    "error.auth_required": "Authentication required",

    "common.ok": "OK",
    "common.cancel": "Cancel",
    "common.save": "Save",
    "common.close": "Close",
    "common.loading": "Loading...",
    "common.retry": "Retry",
  },
  ja: {
    "nav.new_chat": "新しいチャット",
    "nav.chat": "チャット",
    "nav.studios": "code Studios",
    "nav.ai_studio": "AI Studio",
    "nav.projects": "プロジェクト",
    "nav.history": "履歴",
    "nav.agents": "エージェント",
    "nav.appearance": "外観",
    "nav.settings": "設定",

    "chat.welcome_title": "codeに何を作らせますか？",
    "chat.welcome_sub": "フォルダを選び、モデルを選び、タスクを説明してください。すべてこのデバイス内で完結します。",
    "chat.placeholder": "タスクを説明",
    "chat.send": "送信",
    "chat.dictate": "音声入力",
    "chat.attach": "ファイルを追加またはアプリを接続",

    "model.title": "モデルを選択",
    "model.search": "モデルを検索",
    "model.free": "無料",
    "model.cloud": "クラウド",
    "model.local": "ローカル",
    "model.subscriber": "加入者",

    "effort.title": "作業強度",
    "effort.sub": "このチャットでのcodeの作業の強さ",
    "effort.minimal": "最小",
    "effort.light": "軽め",
    "effort.balanced": "バランス",
    "effort.deep": "深め",
    "effort.max": "最大",

    "foot.workspace": "フォルダなし",
    "foot.rights": "標準",
    "foot.credits": "クレジット",

    "account.title": "アカウント",
    "account.sub": "プロフィール、課金、設定を管理",
    "account.name": "名前",
    "account.avatar": "アバター",
    "account.language": "言語",
    "account.lang_en": "English",
    "account.lang_de": "Deutsch",
    "account.lang_es": "Español",
    "account.lang_fr": "Français",
    "account.lang_pt": "Português",
    "account.lang_ja": "日本語",
    "account.update_available": "アップデートあり",
    "account.login": "ログイン",
    "account.logout": "ログアウト",
    "account.close": "閉じる",

    "auth.welcome": "codeへようこそ",
    "auth.note": "ログインしてクレジットを購入し、名前を保存し、デバイスをリンクしてください。",
    "auth.tab_login": "ログイン",
    "auth.tab_register": "登録",
    "auth.email": "メール",
    "auth.password": "パスワード",
    "auth.name": "お名前",
    "auth.login_btn": "ログイン",
    "auth.register_btn": "アカウント作成",
    "auth.cancel": "キャンセル",
    "auth.or": "または以下で続行",
    "auth.terms": "続行すると、利用規約とプライバシーポリシーに同意したものとみなされます。",

    "settings.title": "設定",
    "settings.memory": "グローバルメモリ",
    "settings.memory_desc": "ここに保存されたメモリはすべてのエージェントとプロジェクトに適用されます。",
    "settings.memory_placeholder": "メモリを追加...",
    "settings.save": "保存",
    "settings.cancel": "キャンセル",

    "billing.title": "課金",
    "billing.credits": "クレジット",
    "billing.subscriptions": "サブスクリプション",
    "billing.free_tier": "無料プラン",
    "billing.daily_limit": "1日あたりの制限",
    "billing.usage": "使用量",
    "billing.upgrade": "アップグレード",
    "billing.manage": "サブスクリプション管理",

    "error.generic": "エラーが発生しました",
    "error.network": "ネットワークエラー",
    "error.auth_required": "認証が必要です",

    "common.ok": "OK",
    "common.cancel": "キャンセル",
    "common.save": "保存",
    "common.close": "閉じる",
    "common.loading": "読み込み中...",
    "common.retry": "再試行",
  },
};

let currentLanguage = 'en';

export function getLanguage() {
  return currentLanguage;
}

export function setLanguage(lang) {
  if (translations[lang]) {
    currentLanguage = lang;
    applyTranslations();
    localStorage.setItem('milo-language', lang);
    return true;
  }
  return false;
}

export function t(key) {
  const lang = translations[currentLanguage];
  if (lang && lang[key]) {
    return lang[key];
  }
  // Fallback to English
  if (translations.en[key]) {
    return translations.en[key];
  }
  return key;
}

export function applyTranslations() {
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.getAttribute('data-i18n');
    const translation = t(key);
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
      if (el.hasAttribute('placeholder')) {
        el.placeholder = translation;
      } else {
        el.value = translation;
      }
    } else {
      el.textContent = translation;
    }
  });

  // Update select options
  document.querySelectorAll('[data-i18n-option]').forEach(opt => {
    const key = opt.getAttribute('data-i18n-option');
    opt.textContent = t(key);
  });
}

// Initialize from localStorage
(function() {
  const saved = localStorage.getItem('milo-language');
  if (saved && translations[saved]) {
    currentLanguage = saved;
  }
})();