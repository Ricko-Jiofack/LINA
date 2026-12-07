import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

public class ServeurLina {

    private static final Path DOSSIER_DATA = Paths.get("lina_data");
    private static final Path FICHIER_USERS = DOSSIER_DATA.resolve("utilisateurs.txt");
    private static final Path FICHIER_MSGS = DOSSIER_DATA.resolve("messages.txt");
    private static final Path DOSSIER_UPLOADS = DOSSIER_DATA.resolve("uploads");

    // identifiant -> empreinte SHA-256 du mot de passe
    private static final Map<String, String> UTILISATEURS = new ConcurrentHashMap<>();
    private static final Set<String> EN_LIGNE = ConcurrentHashMap.newKeySet();
    private static final List<String> MESSAGES = new CopyOnWriteArrayList<>();

    public static void main(String[] args) throws Exception {
        preparerStockage();
        chargerDonnees();

        HttpServer serveur = HttpServer.create(new InetSocketAddress("0.0.0.0", 9090), 0);

        serveur.createContext("/", echange -> {
            String chemin = echange.getRequestURI().getPath();
            if ("/".equals(chemin) || "/connexion".equals(chemin)) {
                envoyerHtml(echange, 200, pageConnexion(null));
            } else {
                envoyerTexte(echange, 404, "Page introuvable");
            }
        });

        serveur.createContext("/auth", echange -> {
            if (!"POST".equalsIgnoreCase(echange.getRequestMethod())) {
                envoyerHtml(echange, 200, pageConnexion(null));
                return;
            }
            Map<String, String> params = lireFormulaire(echange.getRequestBody());
            String mode = params.getOrDefault("mode", "login");
            String id = params.getOrDefault("identifiant", "").trim();
            String mdp = params.getOrDefault("motdepasse", "");

            if (id.isEmpty() || mdp.isEmpty()) {
                envoyerHtml(echange, 200, pageConnexion("Veuillez remplir l'identifiant et le mot de passe."));
                return;
            }

            if ("register".equals(mode)) {
                if (UTILISATEURS.containsKey(id)) {
                    envoyerHtml(echange, 200, pageConnexion("Cet identifiant existe déjà."));
                    return;
                }
                enregistrerUtilisateur(id, mdp);
                EN_LIGNE.add(id);
                ajouterMessage("[" + heureActuelle() + "] Système : " + id + " a rejoint LINA.");
                envoyerHtml(echange, 200, pageChat(id));
            } else {
                String hashAttendu = UTILISATEURS.get(id);
                String hashSaisi = hacherMotDePasse(mdp);
                if (hashAttendu != null && hashAttendu.equals(hashSaisi)) {
                    EN_LIGNE.add(id);
                    ajouterMessage("[" + heureActuelle() + "] Système : " + id + " s'est connecté.");
                    envoyerHtml(echange, 200, pageChat(id));
                } else {
                    envoyerHtml(echange, 200, pageConnexion("Identifiant ou mot de passe incorrect (test : marie / 1234)."));
                }
            }
        });

        serveur.createContext("/deconnexion", echange -> {
            String query = echange.getRequestURI().getRawQuery();
            if (query != null && query.startsWith("user=")) {
                String user = URLDecoder.decode(query.substring(5), StandardCharsets.UTF_8).trim();
                if (!user.isEmpty() && EN_LIGNE.remove(user)) {
                    ajouterMessage("[" + heureActuelle() + "] Système : " + user + " s'est déconnecté.");
                }
            }
            envoyerHtml(echange, 200, pageConnexion(null));
        });

        serveur.createContext("/en-ligne", echange -> {
            String query = echange.getRequestURI().getRawQuery();
            if (query != null && query.startsWith("user=")) {
                String user = URLDecoder.decode(query.substring(5), StandardCharsets.UTF_8).trim();
                if (!user.isEmpty() && UTILISATEURS.containsKey(user)) {
                    EN_LIGNE.add(user);
                }
            }
            List<String> tries = new ArrayList<>(EN_LIGNE);
            Collections.sort(tries);
            if (tries.isEmpty()) {
                envoyerHtml(echange, 200, "<span style='font-size:12px;opacity:0.85;'>Personne en ligne</span>");
                return;
            }
            StringBuilder sb = new StringBuilder("<ul style='list-style:none;padding:0;margin:0;'>");
            for (String u : tries) {
                sb.append("<li style='font-size:13px;margin-bottom:6px;'>&#9679; ").append(echapperHtml(u)).append("</li>");
            }
            sb.append("</ul>");
            envoyerHtml(echange, 200, sb.toString());
        });

        serveur.createContext("/envoyer-message", echange -> {
            if (!"POST".equalsIgnoreCase(echange.getRequestMethod())) {
                envoyerTexte(echange, 405, "Méthode non autorisée");
                return;
            }
            Map<String, String> params = lireFormulaire(echange.getRequestBody());
            String auteur = params.getOrDefault("auteur", "Anonyme").trim();
            String texte = params.getOrDefault("message", "").trim();
            if (!texte.isEmpty()) {
                ajouterMessage("[" + heureActuelle() + "] " + auteur + " : " + texte);
            }
            envoyerTexte(echange, 200, "OK");
        });

        serveur.createContext("/messages", echange -> {
            StringBuilder sb = new StringBuilder();
            for (String m : MESSAGES) {
                sb.append(echapperHtml(m)).append("<br>");
            }
            envoyerHtml(echange, 200, sb.toString());
        });

        serveur.createContext("/upload", echange -> {
            if (!"POST".equalsIgnoreCase(echange.getRequestMethod())) {
                envoyerTexte(echange, 405, "Méthode non autorisée");
                return;
            }
            String nomHeader = echange.getRequestHeaders().getFirst("X-Nom-Fichier");
            String nom = (nomHeader == null || nomHeader.isBlank())
                    ? "fichier_" + System.currentTimeMillis() + ".txt"
                    : nomHeader.replaceAll("[^a-zA-Z0-9._-]", "_");
            byte[] data = echange.getRequestBody().readAllBytes();
            Path cible = DOSSIER_UPLOADS.resolve(nom).normalize();
            if (cible.startsWith(DOSSIER_UPLOADS)) {
                Files.write(cible, data);
            }
            envoyerTexte(echange, 200, "OK");
        });

        serveur.createContext("/fichiers", echange -> {
            List<String> noms = listerFichiers();
            if (noms.isEmpty()) {
                envoyerHtml(echange, 200, "<em>Aucun fichier partagé pour l'instant.</em>");
                return;
            }
            StringBuilder sb = new StringBuilder("<ul>");
            for (String nom : noms) {
                sb.append("<li><a href=\"/telecharger?nom=")
                  .append(URLEncoder.encode(nom, StandardCharsets.UTF_8))
                  .append("\">").append(echapperHtml(nom)).append("</a></li>");
            }
            sb.append("</ul>");
            envoyerHtml(echange, 200, sb.toString());
        });

        serveur.createContext("/telecharger", echange -> {
            String query = echange.getRequestURI().getRawQuery();
            String nom = null;
            if (query != null && query.startsWith("nom=")) {
                nom = URLDecoder.decode(query.substring(4), StandardCharsets.UTF_8)
                        .replaceAll("[^a-zA-Z0-9._-]", "_");
            }
            if (nom != null) {
                Path fichier = DOSSIER_UPLOADS.resolve(nom).normalize();
                if (fichier.startsWith(DOSSIER_UPLOADS) && Files.exists(fichier) && Files.isRegularFile(fichier)) {
                    byte[] data = Files.readAllBytes(fichier);
                    echange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + nom + "\"");
                    echange.getResponseHeaders().set("Content-Type", "application/octet-stream");
                    echange.sendResponseHeaders(200, data.length);
                    try (OutputStream os = echange.getResponseBody()) {
                        os.write(data);
                    }
                    return;
                }
            }
            envoyerTexte(echange, 404, "Fichier introuvable");
        });

        serveur.start();
        System.out.println("LINA est démarré ! Ouvre http://localhost:9090 dans ton navigateur.");
    }

    private static void preparerStockage() throws IOException {
        Files.createDirectories(DOSSIER_UPLOADS);
        if (!Files.exists(FICHIER_USERS)) {
            Files.createFile(FICHIER_USERS);
        }
        if (!Files.exists(FICHIER_MSGS)) {
            Files.createFile(FICHIER_MSGS);
        }
    }

    private static void chargerDonnees() throws IOException {
        for (String ligne : Files.readAllLines(FICHIER_USERS, StandardCharsets.UTF_8)) {
            if (!ligne.isBlank() && ligne.contains(":")) {
                String[] parts = ligne.split(":", 2);
                String user = decodeBase64(parts[0]);
                String hashSha256 = parts[1].trim();
                UTILISATEURS.put(user, hashSha256);
            }
        }
        if (!UTILISATEURS.containsKey("marie")) {
            enregistrerUtilisateur("marie", "1234");
        }

        for (String ligne : Files.readAllLines(FICHIER_MSGS, StandardCharsets.UTF_8)) {
            if (!ligne.isBlank()) {
                MESSAGES.add(decodeBase64(ligne));
            }
        }
        if (MESSAGES.isEmpty()) {
            ajouterMessage("[" + heureActuelle() + "] Système : Bienvenue sur LINA (réseau local sans Internet).");
        }
    }

    private static void enregistrerUtilisateur(String id, String mdpClair) throws IOException {
        String hash = hacherMotDePasse(mdpClair);
        UTILISATEURS.put(id, hash);
        String ligne = encodeBase64(id) + ":" + hash + System.lineSeparator();
        Files.writeString(FICHIER_USERS, ligne, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    private static String hacherMotDePasse(String mdpClair) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(mdpClair.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible", e);
        }
    }

    private static void ajouterMessage(String msg) throws IOException {
        MESSAGES.add(msg);
        String ligne = encodeBase64(msg) + System.lineSeparator();
        Files.writeString(FICHIER_MSGS, ligne, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    private static List<String> listerFichiers() throws IOException {
        List<String> liste = new ArrayList<>();
        if (Files.exists(DOSSIER_UPLOADS)) {
            try (var stream = Files.list(DOSSIER_UPLOADS)) {
                stream.filter(Files::isRegularFile)
                      .map(p -> p.getFileName().toString())
                      .sorted()
                      .forEach(liste::add);
            }
        }
        return liste;
    }

    private static String encodeBase64(String texte) {
        return Base64.getEncoder().encodeToString(texte.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeBase64(String b64) {
        return new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
    }

    private static String pageConnexion(String erreur) {
        String blocErreur = (erreur != null)
                ? "<div style='background:#fee2e2;color:#991b1b;padding:10px;border-radius:6px;margin-bottom:14px;font-size:13px;'>" + echapperHtml(erreur) + "</div>"
                : "";

        return String.join("\n",
            "<!DOCTYPE html>",
            "<html lang=\"fr\">",
            "<head>",
            "  <meta charset=\"UTF-8\">",
            "  <title>LINA - Connexion</title>",
            "  <style>",
            "    * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', Arial, sans-serif; }",
            "    body { display: flex; height: 100vh; }",
            "    .gauche { width: 50%; background: linear-gradient(135deg, #1b85e5, #0f6cbd); color: white; padding: 60px; display: flex; flex-direction: column; justify-content: center; }",
            "    .logo { font-size: 28px; font-weight: bold; margin-bottom: 6px; }",
            "    .sous-logo { font-size: 14px; opacity: 0.9; margin-bottom: 35px; }",
            "    .gauche h1 { font-size: 26px; margin-bottom: 10px; }",
            "    .gauche p { font-size: 15px; opacity: 0.9; margin-bottom: 25px; }",
            "    .liste { list-style: none; }",
            "    .liste li { margin-bottom: 12px; font-size: 15px; }",
            "    .droite { width: 50%; background: #f8fafc; display: flex; justify-content: center; align-items: center; padding: 40px; }",
            "    .boite { width: 100%; max-width: 360px; }",
            "    .onglets { display: flex; background: #e2e8f0; border-radius: 8px; padding: 4px; margin-bottom: 25px; }",
            "    .onglet { flex: 1; text-align: center; padding: 8px; border-radius: 6px; cursor: pointer; font-size: 14px; font-weight: 600; color: #475569; border: none; background: transparent; }",
            "    .onglet.actif { background: white; color: #0f172a; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }",
            "    .boite h2 { font-size: 22px; color: #0f172a; margin-bottom: 6px; }",
            "    .boite .aide { font-size: 13px; color: #64748b; margin-bottom: 20px; }",
            "    label { display: block; font-size: 13px; font-weight: 600; color: #334155; margin-bottom: 6px; }",
            "    input { width: 100%; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 6px; margin-bottom: 16px; font-size: 14px; }",
            "    .btn-bleu { width: 100%; padding: 11px; background: #1b85e5; color: white; border: none; border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer; }",
            "    .btn-bleu:hover { background: #0f6cbd; }",
            "  </style>",
            "</head>",
            "<body>",
            "  <div class=\"gauche\">",
            "    <div class=\"logo\">LINA</div>",
            "    <div class=\"sous-logo\">En interne, sans Internet</div>",
            "    <h1>La messagerie de votre entreprise</h1>",
            "    <p>Échangez en toute sécurité sur votre réseau local.</p>",
            "    <ul class=\"liste\">",
            "      <li>Messagerie instantanée</li>",
            "      <li>Partage de fichiers</li>",
            "      <li>Appels audio et vidéo</li>",
            "    </ul>",
            "  </div>",
            "  <div class=\"droite\">",
            "    <div class=\"boite\">",
            "      <div class=\"onglets\">",
            "        <button type=\"button\" class=\"onglet actif\" id=\"tab-login\" onclick=\"basculer('login')\">S'identifier</button>",
            "        <button type=\"button\" class=\"onglet\" id=\"tab-register\" onclick=\"basculer('register')\">Créer un compte</button>",
            "      </div>",
            "      <h2 id=\"titre-form\">S'identifier</h2>",
            "      <p class=\"aide\" id=\"sous-titre-form\">Entrez vos identifiants pour accéder à votre espace.</p>",
            blocErreur,
            "      <form method=\"POST\" action=\"/auth\">",
            "        <input type=\"hidden\" name=\"mode\" id=\"mode-input\" value=\"login\">",
            "        <label>Identifiant</label>",
            "        <input type=\"text\" name=\"identifiant\" placeholder=\"Ex: marie\" required>",
            "        <label>Mot de passe</label>",
            "        <input type=\"password\" name=\"motdepasse\" placeholder=\"1234\" required>",
            "        <button type=\"submit\" class=\"btn-bleu\" id=\"btn-action\">Se connecter</button>",
            "      </form>",
            "    </div>",
            "  </div>",
            "  <script>",
            "    function basculer(mode) {",
            "      var isLogin = (mode === 'login');",
            "      document.getElementById('tab-login').classList.toggle('actif', isLogin);",
            "      document.getElementById('tab-register').classList.toggle('actif', !isLogin);",
            "      document.getElementById('mode-input').value = mode;",
            "      document.getElementById('titre-form').textContent = isLogin ? \"S'identifier\" : \"Créer un compte\";",
            "      document.getElementById('sous-titre-form').textContent = isLogin",
            "        ? \"Entrez vos identifiants pour accéder à votre espace.\"",
            "        : \"Choisissez un identifiant pour rejoindre le réseau local.\";",
            "      document.getElementById('btn-action').textContent = isLogin ? \"Se connecter\" : \"S'inscrire\";",
            "    }",
            "  </script>",
            "</body>",
            "</html>"
        );
    }

    private static String pageChat(String utilisateur) {
        String userSafe = echapperHtml(utilisateur);
        String userEnc = URLEncoder.encode(utilisateur, StandardCharsets.UTF_8);
        return String.join("\n",
            "<!DOCTYPE html>",
            "<html lang=\"fr\">",
            "<head>",
            "  <meta charset=\"UTF-8\">",
            "  <title>LINA - Espace interne</title>",
            "  <style>",
            "    body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #f1f5f9; display: flex; height: 100vh; }",
            "    .sidebar { width: 260px; background: #0f6cbd; color: white; padding: 20px; display: flex; flex-direction: column; justify-content: space-between; }",
            "    .nav-item { display: block; padding: 9px 10px; border-radius: 6px; margin-bottom: 6px; font-size: 14px; cursor: pointer; color: white; background: transparent; border: none; width: 100%; text-align: left; }",
            "    .nav-item:hover, .nav-item.actif { background: rgba(255,255,255,0.2); font-weight: 600; }",
            "    .online-box { background: rgba(0,0,0,0.15); border-radius: 8px; padding: 10px 12px; margin-top: 12px; }",
            "    .online-title { font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; opacity: 0.85; margin-bottom: 8px; font-weight: 600; }",
            "    .main { flex: 1; display: flex; flex-direction: column; padding: 20px; gap: 15px; overflow-y: auto; }",
            "    .card { background: white; border-radius: 10px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }",
            "    #zone-messages { height: 220px; overflow-y: auto; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; margin-bottom: 12px; background: #f8fafc; line-height: 1.6; }",
            "    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }",
            "    input[type=\"text\"] { flex: 1; padding: 10px; border: 1px solid #cbd5e1; border-radius: 6px; }",
            "    button { padding: 10px 16px; background: #1b85e5; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; }",
            "    button:hover { background: #0f6cbd; }",
            "    button.rouge { background: #dc2626; }",
            "    button.rouge:hover { background: #b91c1c; }",
            "    video { width: 320px; max-width: 100%; height: 190px; background: #0f172a; border-radius: 8px; object-fit: cover; }",
            "    .statut-appel { font-size: 13px; color: #334155; background: #f1f5f9; padding: 10px 12px; border-radius: 6px; margin-top: 10px; }",
            "  </style>",
            "</head>",
            "<body>",
            "  <div class=\"sidebar\">",
            "    <div>",
            "      <h2>LINA LAN</h2>",
            "      <p style=\"font-size:13px;\">Connecté : <strong>" + userSafe + "</strong></p>",
            "      <hr style=\"border-color:rgba(255,255,255,0.2);margin:15px 0;\">",
            "      <button type=\"button\" class=\"nav-item actif\" id=\"nav-chat\" onclick=\"afficherSection('chat')\">Messagerie instantanée</button>",
            "      <button type=\"button\" class=\"nav-item\" id=\"nav-fichiers\" onclick=\"afficherSection('fichiers')\">Partage de fichiers</button>",
            "      <button type=\"button\" class=\"nav-item\" id=\"nav-appel\" onclick=\"afficherSection('appel')\">Appels audio et vidéo (LAN)</button>",
            "      <div class=\"online-box\">",
            "        <div class=\"online-title\">En ligne (LAN)</div>",
            "        <div id=\"liste-en-ligne\">Chargement...</div>",
            "      </div>",
            "    </div>",
            "    <a href=\"/deconnexion?user=" + userEnc + "\" style=\"color:white;text-decoration:none;font-size:13px;\">Déconnexion</a>",
            "  </div>",
            "  <div class=\"main\">",
            "    <div class=\"card\" id=\"sec-chat\">",
            "      <h3>Messagerie instantanée (réseau local)</h3>",
            "      <div id=\"zone-messages\">Chargement...</div>",
            "      <div class=\"row\">",
            "        <input type=\"text\" id=\"champ-message\" placeholder=\"Écrivez un message sur le réseau local...\" onkeydown=\"if(event.key==='Enter') envoyerMessage();\">",
            "        <button onclick=\"envoyerMessage()\">Envoyer</button>",
            "      </div>",
            "    </div>",
            "    <div class=\"card\" id=\"sec-fichiers\">",
            "      <h3>Partage de fichiers</h3>",
            "      <div class=\"row\" style=\"margin-bottom:10px;\">",
            "        <input type=\"file\" id=\"champ-fichier\">",
            "        <button onclick=\"envoyerFichier()\">Partager</button>",
            "      </div>",
            "      <div id=\"liste-fichiers\">Chargement...</div>",
            "    </div>",
            "    <div class=\"card\" id=\"sec-appel\">",
            "      <h3>Appels audio et vidéo (LAN)</h3>",
            "      <p style=\"font-size:13px;color:#64748b;margin-bottom:12px;\">Salle d'appel locale sans Internet (aperçu caméra/micro + annonce dans le chat LAN).</p>",
            "      <video id=\"apercu-video\" autoplay playsinline muted></video>",
            "      <div class=\"row\" style=\"margin-top:12px;\">",
            "        <button type=\"button\" onclick=\"demarrerAppel()\">Démarrer l'appel</button>",
            "        <button type=\"button\" onclick=\"basculerMicro()\" id=\"btn-micro\">Micro : ON</button>",
            "        <button type=\"button\" onclick=\"basculerCamera()\" id=\"btn-cam\">Caméra : ON</button>",
            "        <button type=\"button\" class=\"rouge\" onclick=\"raccrocherAppel()\">Raccrocher</button>",
            "      </div>",
            "      <div class=\"statut-appel\" id=\"statut-appel\">Statut : En attente (aucun appel actif).</div>",
            "    </div>",
            "  </div>",
            "  <script>",
            "    var auteur = \"" + userSafe + "\";",
            "    var fluxMedia = null;",
            "    var microActif = true;",
            "    var camActive = true;",
            "    function afficherSection(nom) {",
            "      document.getElementById('sec-chat').style.display = (nom === 'chat' || nom === 'all') ? 'block' : 'none';",
            "      document.getElementById('sec-fichiers').style.display = (nom === 'fichiers' || nom === 'all') ? 'block' : 'none';",
            "      document.getElementById('sec-appel').style.display = (nom === 'appel' || nom === 'all') ? 'block' : 'none';",
            "      document.getElementById('nav-chat').classList.toggle('actif', nom === 'chat');",
            "      document.getElementById('nav-fichiers').classList.toggle('actif', nom === 'fichiers');",
            "      document.getElementById('nav-appel').classList.toggle('actif', nom === 'appel');",
            "    }",
            "    afficherSection('all');",
            "    function posterMessageTexte(texte, viderChamp) {",
            "      var corps = 'auteur=' + encodeURIComponent(auteur) + '&message=' + encodeURIComponent(texte);",
            "      fetch('/envoyer-message', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: corps })",
            "        .then(function(){ if (viderChamp) document.getElementById('champ-message').value = ''; rafraichirMessages(); });",
            "    }",
            "    function rafraichirMessages() {",
            "      fetch('/messages').then(function(r){ return r.text(); }).then(function(html){",
            "        var box = document.getElementById('zone-messages');",
            "        box.innerHTML = html;",
            "        box.scrollTop = box.scrollHeight;",
            "      });",
            "    }",
            "    function rafraichirEnLigne() {",
            "      fetch('/en-ligne?user=' + encodeURIComponent(auteur)).then(function(r){ return r.text(); }).then(function(html){",
            "        document.getElementById('liste-en-ligne').innerHTML = html;",
            "      });",
            "    }",
            "    function envoyerMessage() {",
            "      var input = document.getElementById('champ-message');",
            "      var texte = input.value.trim();",
            "      if (!texte) return;",
            "      posterMessageTexte(texte, true);",
            "    }",
            "    function envoyerFichier() {",
            "      var fileInput = document.getElementById('champ-fichier');",
            "      if (!fileInput.files.length) return;",
            "      var fichier = fileInput.files[0];",
            "      fetch('/upload', { method: 'POST', headers: { 'X-Nom-Fichier': fichier.name }, body: fichier })",
            "        .then(function(){ fileInput.value = ''; rafraichirFichiers(); });",
            "    }",
            "    function rafraichirFichiers() {",
            "      fetch('/fichiers').then(function(r){ return r.text(); }).then(function(html){",
            "        document.getElementById('liste-fichiers').innerHTML = html;",
            "      });",
            "    }",
            "    function demarrerAppel() {",
            "      var statut = document.getElementById('statut-appel');",
            "      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {",
            "        navigator.mediaDevices.getUserMedia({ video: true, audio: true }).then(function(stream) {",
            "          fluxMedia = stream;",
            "          document.getElementById('apercu-video').srcObject = stream;",
            "          statut.textContent = 'Statut : Appel audio/vidéo LAN actif (' + auteur + ').';",
            "          posterMessageTexte('[Appel LAN] ' + auteur + ' a démarré un appel audio/vidéo.', false);",
            "        }).catch(function() {",
            "          statut.textContent = 'Statut : Appel LAN démarré en mode simulation (caméra/micro non autorisés ou absents).';",
            "          posterMessageTexte('[Appel LAN] ' + auteur + ' a rejoint la salle d\\'appel LAN.', false);",
            "        });",
            "      } else {",
            "        statut.textContent = 'Statut : Appel LAN démarré en mode simulation.';",
            "        posterMessageTexte('[Appel LAN] ' + auteur + ' a rejoint la salle d\\'appel LAN.', false);",
            "      }",
            "    }",
            "    function basculerMicro() {",
            "      microActif = !microActif;",
            "      if (fluxMedia) { fluxMedia.getAudioTracks().forEach(function(t){ t.enabled = microActif; }); }",
            "      document.getElementById('btn-micro').textContent = 'Micro : ' + (microActif ? 'ON' : 'OFF');",
            "    }",
            "    function basculerCamera() {",
            "      camActive = !camActive;",
            "      if (fluxMedia) { fluxMedia.getVideoTracks().forEach(function(t){ t.enabled = camActive; }); }",
            "      document.getElementById('btn-cam').textContent = 'Caméra : ' + (camActive ? 'ON' : 'OFF');",
            "    }",
            "    function raccrocherAppel() {",
            "      if (fluxMedia) { fluxMedia.getTracks().forEach(function(t){ t.stop(); }); fluxMedia = null; }",
            "      document.getElementById('apercu-video').srcObject = null;",
            "      document.getElementById('statut-appel').textContent = 'Statut : Appel terminé.';",
            "      posterMessageTexte('[Appel LAN] ' + auteur + ' a quitté l\\'appel.', false);",
            "    }",
            "    rafraichirMessages();",
            "    rafraichirFichiers();",
            "    rafraichirEnLigne();",
            "    setInterval(rafraichirMessages, 2000);",
            "    setInterval(rafraichirFichiers, 4000);",
            "    setInterval(rafraichirEnLigne, 3000);",
            "  </script>",
            "</body>",
            "</html>"
        );
    }

    private static Map<String, String> lireFormulaire(InputStream is) throws IOException {
        String body = new String(is.readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> map = new HashMap<>();
        for (String pair : body.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                String k = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
                map.put(k, v);
            }
        }
        return map;
    }

    private static String heureActuelle() {
        return LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm"));
    }

    private static String echapperHtml(String s) {
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private static void envoyerHtml(HttpExchange echange, int code, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        echange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        echange.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = echange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void envoyerTexte(HttpExchange echange, int code, String texte) throws IOException {
        byte[] bytes = texte.getBytes(StandardCharsets.UTF_8);
        echange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        echange.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = echange.getResponseBody()) {
            os.write(bytes);
        }
    }
}