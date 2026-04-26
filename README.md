# LAB6_sec_android
<img width="1232" height="513" alt="image" src="https://github.com/user-attachments/assets/a503988f-d9fc-4aaa-86d4-1b60a789e6ed" />
<img width="1919" height="861" alt="image" src="https://github.com/user-attachments/assets/40f97410-a2ab-437d-b19d-cff45c18faba" />
<img width="1648" height="274" alt="image" src="https://github.com/user-attachments/assets/53e93c58-35c1-4402-939b-0ef9d3210007" />
<img width="1579" height="174" alt="image" src="https://github.com/user-attachments/assets/228a7e4a-edb1-4109-b4ea-5b5f5f6f8867" />
<img width="1633" height="197" alt="image" src="https://github.com/user-attachments/assets/32260560-d6e7-413d-82de-d74c7f6695bc" />
# Corrélation OWASP MASVS / MASTG — UnCrackable-Level1

> **Application analysée :** `owasp.mstg.uncrackable1` — UnCrackable-Level1.apk v1.0  
> **Standard de référence :** OWASP MASVS v2.1.0 (janvier 2024)  
> **Guide de test :** OWASP MASTG (Mobile Application Security Testing Guide)  
> **Date :** 26 avril 2026  

---

## Vue d'ensemble des catégories MASVS impactées

| Catégorie MASVS | Intitulé | Vulnérabilités trouvées | Statut |
|---|---|---|---|
| MASVS-CRYPTO | Cryptographie | 2 | ❌ NON CONFORME |
| MASVS-RESILIENCE | Résilience & Anti-tampering | 2 | ❌ NON CONFORME |
| MASVS-STORAGE | Stockage des données | 1 | ❌ NON CONFORME |
| MASVS-CODE | Qualité du code | 1 | ⚠️ PARTIEL |
| MASVS-AUTH | Authentification | 0 | ✅ N/A |
| MASVS-NETWORK | Communication réseau | 0 | ✅ N/A |

---

## Corrélations détaillées

---

### Vulnérabilité #1 — Clé AES codée en dur

**Référence MASVS :** `MASVS-CRYPTO-1`  
**Libellé de l'exigence :** *"L'application emploie des mécanismes de chiffrement actuels et les utilise selon les meilleures pratiques — notamment, les clés cryptographiques ne doivent pas être codées en dur dans le code source."*

**Référence MASVS v1 (legacy) :** `MSTG-CRYPTO-1` — *"L'application ne se repose pas sur une cryptographie symétrique avec des clés codées en dur comme unique méthode de chiffrement."*

**Preuve de non-conformité :**

La clé AES est stockée en clair directement dans le bytecode DEX, dans la classe `sg/vantagepoint/uncrackable1/a` :

```java
// Classe sg.vantagepoint.uncrackable1.a — méthode a()
// Clé AES 128-bit récupérée statiquement dans le bytecode
SecretKeySpec localSecretKeySpec = new SecretKeySpec(
    Arrays.copyOf(
        MessageDigest.getInstance("MD5").digest(
            "8d127684cbc37c17616d806cf50473cc".getBytes()
        ),
        16
    ),
    "AES"
);
```

Extraction statique confirmée via androguard :
```
Chaîne extraite du DEX : '8d127684cbc37c17616d806cf50473cc'
Algorithme utilisé     : 'AES/ECB/PKCS7Padding'
Secret chiffré (B64)   : '5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc='
```

**Impact :** Un attaquant peut déchiffrer le secret de l'application en quelques secondes par analyse statique, sans exécuter l'application. La clé identique pour toutes les installations rend tout chiffrement inutile.

**Remédiation :** Utiliser l'Android Keystore System (`KeyGenerator` + `KeyStore`) pour générer et stocker les clés de façon sécurisée. Ne jamais inclure de matériel de clé dans le code source ou les ressources.

---

### Vulnérabilité #2 — Mode de chiffrement ECB non recommandé

**Référence MASVS :** `MASVS-CRYPTO-1`  
**Libellé de l'exigence :** *"L'application utilise des implémentations éprouvées de primitives cryptographiques et les configure selon les paramètres conformes aux bonnes pratiques de l'industrie."*

**Référence MASVS v1 (legacy) :** `MSTG-CRYPTO-3` — *"L'application utilise des primitives cryptographiques adaptées au cas d'usage, configurées avec des paramètres respectant les bonnes pratiques."*

**Preuve de non-conformité :**

```java
// Classe sg/vantagepoint/a/a.java — méthode a()
Cipher localCipher = Cipher.getInstance("AES/ECB/PKCS7Padding");
```

Le mode ECB (Electronic Code Book) est déterministe et ne fait pas usage d'un vecteur d'initialisation (IV). Des blocs de texte clair identiques produisent des blocs chiffrés identiques, ce qui rend le chiffrement vulnérable aux attaques par analyse de motifs.

**Impact :** Même si la clé était correctement gérée, le mode ECB permettrait à un attaquant d'identifier des patterns dans le texte chiffré et potentiellement de retrouver des informations sur le texte en clair sans connaître la clé.

**Remédiation :** Remplacer ECB par un mode authentifié comme AES-GCM (`AES/GCM/NoPadding`) qui inclut un IV aléatoire et une authentification du chiffrement (AEAD).

---

### Vulnérabilité #3 — Détection de root bypassable

**Référence MASVS :** `MASVS-RESILIENCE-1`  
**Libellé de l'exigence :** *"L'application détecte et répond aux tentatives d'altération de l'environnement d'exécution — notamment la présence d'un device rooté ou jailbreaké — de manière robuste et difficile à contourner."*

**Référence MASVS v1 (legacy) :** `MSTG-RESILIENCE-1` — *"L'application détecte et répond aux indicateurs d'un environnement rooté ou jailbreaké."*

**Preuve de non-conformité :**

La détection repose sur trois vérifications statiques, toutes identifiables et contournables par analyse statique :

```java
// Classe sg/vantagepoint/a/c.java — méthodes a(), b(), c()
// Vérification 1 : présence de fichiers su
String[] paths = {
    "/system/app/Superuser.apk",
    "/system/xbin/daemonsu",
    "/system/bin/.ext/.su",
    "/system/etc/.has_su_daemon",
    "/system/etc/.installed_su_daemon",
    "/system/etc/init.d/99SuperSUDaemon",
    "/dev/com.koushikdutta.superuser.daemon/"
};
// Vérification 2 : variable PATH contenant "su"
System.getenv("PATH").split(":") → contains "su"
// Vérification 3 : build "test-keys"
Build.TAGS.contains("test-keys")
```

Contournement trivial possible via `frida` avec un simple hook :
```javascript
Java.perform(function() {
    Java.use("java.lang.System").exit.implementation = function(code) {};
});
```

**Impact :** L'ensemble des protections de l'application est neutralisé si la détection de root est contournée, exposant la logique interne à l'analyse dynamique.

**Remédiation :** Implémenter la Play Integrity API (anciennement SafetyNet Attestation) avec validation côté serveur. Compléter par des vérifications natives (code NDK) résistantes au hooking Java.

---

### Vulnérabilité #4 — Vérification client-side uniquement (absence de validation serveur)

**Référence MASVS :** `MASVS-RESILIENCE-2`  
**Libellé de l'exigence :** *"L'application implémente des mécanismes d'intégrité pour s'assurer que ses composants critiques ne peuvent pas être altérés — la logique de sécurité ne doit pas résider uniquement côté client."*

**Référence MASVS complémentaire :** `MASVS-AUTH-1` — *"L'application utilise des mécanismes d'authentification et d'autorisation sécurisés et de bonnes pratiques."*

**Référence MASVS v1 (legacy) :** `MSTG-RESILIENCE-2` — *"L'application empêche le débogage et/ou détecte et répond aux tentatives de débogage."*

**Preuve de non-conformité :**

```java
// Classe sg/vantagepoint/uncrackable1/MainActivity.java — méthode verify()
public void verify(View view) {
    String input = ((EditText) findViewById(R.id.edit_text)).getText().toString();
    // La vérification se fait 100% localement
    if (sg.vantagepoint.uncrackable1.a.a(input)) {
        showDialog("Success!", "This is the correct secret.");
    } else {
        showDialog("Nope...", "That's not it. Try again.");
    }
}

// Classe sg/vantagepoint/uncrackable1/a.java — méthode a()
// Le secret attendu est calculé localement via AES decrypt
public static boolean a(String input) {
    byte[] secret = sg.vantagepoint.a.a.a(
        b("8d127684cbc37c17616d806cf50473cc"),
        Base64.decode("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=", 0)
    );
    return input.equals(new String(secret));
}
```

**Impact :** La réponse attendue est calculable statiquement ou en hookant `String.equals()` à l'exécution. Aucune interaction réseau n'est nécessaire pour bypasser la vérification.

**Remédiation :** Implémenter un protocole challenge-réponse côté serveur. La valeur correcte ne doit jamais résider dans l'APK.

---

### Vulnérabilité #5 — android:allowBackup="true"

**Référence MASVS :** `MASVS-STORAGE-2`  
**Libellé de l'exigence :** *"L'application empêche l'accès non autorisé aux données sensibles, notamment via les mécanismes de sauvegarde du système d'exploitation mobile."*

**Référence MASVS v1 (legacy) :** `MSTG-STORAGE-8` — *"Aucune donnée sensible n'est incluse dans les sauvegardes générées par le système d'exploitation mobile."*

**Preuve de non-conformité :**

```xml
<!-- AndroidManifest.xml -->
<application
    android:allowBackup="true"
    android:icon="@drawable/ic_launcher"
    android:label="@string/app_name"
    android:theme="@style/AppTheme">
```

Commande d'exploitation possible depuis un PC avec accès ADB :
```bash
adb backup -apk -f backup.ab owasp.mstg.uncrackable1
# Extrait toutes les données privées de l'application sans root
```

**Impact :** Exfiltration possible des données privées de l'application depuis un device physiquement accessible ou via ADB. Dans une application de production, cela exposerait des tokens de session, bases de données, préférences.

**Remédiation :** Définir `android:allowBackup="false"` dans le manifest. Si des sauvegardes sont nécessaires, utiliser `android:fullBackupContent` avec des règles excluant les données sensibles.

---

## Tests MASTG complémentaires

### Test complémentaire #1 — MASTG-TEST-0013 : Testing Symmetric Cryptography (Android)

**Référence :** [`MASTG-TEST-0013`](https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0013/)  
**MASVS couvert :** `MASVS-CRYPTO-1`  
**Objectif :** Identifier toutes les instances de chiffrement symétrique dans le code et vérifier qu'aucune clé n'est codée en dur ou dérivée de façon prévisible.

**Procédure de test (statique) :**

1. Décompiler l'APK avec JADX : rechercher les imports `javax.crypto.*`, `java.security.*`
2. Identifier toutes les instanciations de `SecretKeySpec` et `KeyGenerator`
3. Pour chaque instance, tracer l'origine du matériel de clé (variable, constante, dérivation)
4. Vérifier que les clés ne proviennent pas de constantes littérales, chaînes hardcodées ou tableaux d'octets fixes

**Procédure de test (dynamique) avec Frida :**

```javascript
// Hook sur SecretKeySpec pour intercepter les clés utilisées à l'exécution
Java.perform(function() {
    var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, algo) {
        console.log('[*] SecretKeySpec instanciée');
        console.log('    Algo : ' + algo);
        console.log('    Clé  : ' + key);
        return this.$init(key, algo);
    };
});
```

**Application à UnCrackable-Level1 :** Ce test confirmerait la présence de la clé `8d127684cbc37c17616d806cf50473cc` passée directement à `SecretKeySpec`, validant la non-conformité à `MASVS-CRYPTO-1`.

---

### Test complémentaire #2 — MASTG-TEST-0045 : Testing Root Detection (Android)

**Référence :** [`MASTG-TEST-0045`](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0045/)  
**MASVS couvert :** `MASVS-RESILIENCE-1`  
**Objectif :** Évaluer la robustesse des mécanismes de détection de root et déterminer s'ils peuvent être contournés avec des outils standards.

**Procédure de test :**

**Étape 1 — Analyse statique :**
```bash
# Extraire les chaînes liées à la détection de root
jadx -d output/ UnCrackable-Level1.apk
grep -r "su\|superuser\|test-keys\|Superuser" output/
```

**Étape 2 — Bypass avec objection :**
```bash
# Attacher objection à l'application en cours d'exécution
objection -g owasp.mstg.uncrackable1 explore
# Désactiver la détection de root
android root disable
```

**Étape 3 — Bypass avec Frida (hook System.exit) :**
```javascript
Java.perform(function() {
    // Hook 1 : empêcher la fermeture de l'app
    Java.use("java.lang.System").exit.implementation = function(code) {
        console.log("[*] System.exit(" + code + ") intercepté et neutralisé");
    };
    // Hook 2 : falsifier les vérifications de fichiers
    Java.use("java.io.File").exists.implementation = function() {
        console.log("[*] File.exists() appelé sur : " + this.getPath());
        return false; // Toujours retourner "fichier absent"
    };
});
```

**Critères d'évaluation :** Selon le MASTG, si la détection peut être bypassée avec des outils standards comme objection sans analyse statique ou dynamique approfondie, le mécanisme est considéré comme insuffisant pour la conformité `MASVS-RESILIENCE-1`.

**Application à UnCrackable-Level1 :** Les trois méthodes de bypass ci-dessus fonctionnent sur cette application, confirmant la non-conformité.

---

## Tableau de synthèse MASVS

| Vulnérabilité | Référence MASVS v2 | Référence MASVS v1 | Sévérité | Statut |
|---|---|---|---|---|
| Clé AES codée en dur | `MASVS-CRYPTO-1` | `MSTG-CRYPTO-1` | 🔴 Élevée | ❌ Non conforme |
| Mode ECB non sécurisé | `MASVS-CRYPTO-1` | `MSTG-CRYPTO-3` | 🟠 Moyenne | ❌ Non conforme |
| Détection root bypassable | `MASVS-RESILIENCE-1` | `MSTG-RESILIENCE-1` | 🔴 Élevée | ❌ Non conforme |
| Vérification client-side only | `MASVS-RESILIENCE-2` | `MSTG-RESILIENCE-2` | 🔴 Élevée | ❌ Non conforme |
| allowBackup=true | `MASVS-STORAGE-2` | `MSTG-STORAGE-8` | 🟢 Faible | ❌ Non conforme |

---

## Tests MASTG complémentaires identifiés

| ID Test | Catégorie | Objectif | Outils recommandés |
|---|---|---|---|
| `MASTG-TEST-0013` | MASVS-CRYPTO | Détecter les clés symétriques hardcodées | JADX, Frida, grep |
| `MASTG-TEST-0045` | MASVS-RESILIENCE | Évaluer et bypasser la détection de root | Frida, objection, adb |
| `MASTG-TEST-0001` | MASVS-STORAGE | Analyser le stockage local des données sensibles | adb, sqlite3, objection |
| `MASTG-TEST-0014` | MASVS-CRYPTO | Vérifier la configuration des algorithmes crypto | JADX, Frida, RMS |

[analyse_info.txt](https://github.com/user-attachments/files/27106101/analyse_info.txt)
[download.pdf](https://github.com/user-attachments/files/27106100/download.pdf)
Date d'analyse : Sun 26 Apr 2026 04:37:03 PM EDT
Analyste : yahya
VM Mobexler version : Version non disponible
APK analysé : UnCrackable-Level1.apk
1da8bf57d266109f9a07c01bf7111a1975ce01f190b9d914bcd3ae3dbef96f21  UnCrackable-Level1.apk
Fin d'analyse : Sun 26 Apr 2026 04:50:52 PM EDT
Début d'analyse : Sun 26 Apr 2026 04:51:05 PM EDT
Score de sécurité : 55/1000
