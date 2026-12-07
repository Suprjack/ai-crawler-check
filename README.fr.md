# ai-crawler-check

[English](README.md) · **Français**

Les robots des IA peuvent-ils lire votre site ? L'outil interroge votre page d'accueil avec l'identité de 8 robots (GPTBot, OAI-SearchBot, PerplexityBot, Google-Extended, ClaudeBot, Claude-SearchBot, Bingbot, Applebot-Extended), compare chaque réponse à celle d'un navigateur normal, et lit ce que votre `robots.txt` dit de chacun.

Aucune dépendance. Node 22.18 ou plus récent exécute directement le code TypeScript.

Version en ligne, sans rien installer : **https://www.zaouri.com/fr/outils/robots-ia**

```
$ node cli.ts www.zaouri.com
www.zaouri.com
  reference browser : HTTP 200
  edge              : Vercel
  robots.txt        : found

  GPTBot             HTTP 200  robots.txt: allowed       nothing blocking observed
  ClaudeBot          HTTP 200  robots.txt: allowed       nothing blocking observed
  ...
```

## Pourquoi

Un `robots.txt` qui autorise un robot ne dit rien de ce que fait votre CDN. Depuis le 1er juillet 2025, Cloudflare bloque par défaut les robots d'IA sur les nouveaux domaines ([Cloudflare](https://blog.cloudflare.com/content-independence-day-no-ai-crawl-without-compensation/)). Un site peut être ouvert dans son `robots.txt` et fermé à l'entrée, sans que son propriétaire ait la moindre raison de le savoir.

## Utilisation

```bash
git clone https://github.com/Suprjack/ai-crawler-check.git
cd ai-crawler-check
node cli.ts exemple.com          # rapport lisible
node cli.ts exemple.com --json   # pour un script
npm test                         # 36 tests hors ligne
```

Codes de sortie : `0` rien de bloquant observé · `1` au moins un robot bloqué · `2` aucun verdict possible · `64` saisie invalide.

## Ce qu'un résultat prouve, et ce qu'il ne prouve pas

| Verdict | Sens |
|---|---|
| **blocked at the edge** (bloqué à l'entrée) | L'identité du robot reçoit 401/402/403/405/406/429/503 ou un défi Cloudflare, alors que le navigateur reçoit 200 sur la même adresse. Le blocage est démontré. |
| **blocked by robots.txt** | Le groupe qui nomme ce robot dit `Disallow: /`. |
| **nothing blocking observed** (rien de bloquant observé) | L'identité du robot a reçu une réponse. Ce n'est **pas** « autorisé » : les vrais robots sont reconnus à leurs adresses IP, l'outil ne fait qu'emprunter leur nom. |
| **not measurable** (non mesurable) | La requête navigateur de référence est refusée elle aussi. Sans cet écart il n'y a rien à comparer, donc aucun robot n'est déclaré bloqué. |
| **no answer** | Échec réseau sur cette requête. |

La règle « non mesurable » vient d'un cas réel : un site derrière Cloudflare a répondu 403 au navigateur **et** aux 8 robots. Une première version annonçait « 8 robots bloqués, 0/8 ». C'était faux : le navigateur était refusé pour la même raison, rien ne montrait que les robots étaient traités différemment.

## Sécurité, si vous le mettez derrière un formulaire

L'outil appelle des adresses choisies par la personne qui tape le domaine. `src/check.ts` :

- n'accepte qu'un nom de domaine (pas d'adresse IP, pas de port, pas de `localhost`, `.local`, `.internal`…), et le revérifie à chaque redirection ;
- résout lui-même A et AAAA, et refuse si **une seule** réponse est une adresse privée ou réservée ;
- attache la connexion à l'adresse qu'il vient de vérifier, pour qu'une seconde réponse DNS ne puisse pas glisser une adresse privée (DNS rebinding) ;
- suit au plus 3 redirections, 6 s par requête, 20 s par vérification, lit au plus 64 Ko, et ne renvoie jamais le contenu distant.

`createRateLimiter` dans `src/robots-ia.ts` vit en mémoire : il ralentit un client sur une instance, ce n'est pas une limite globale.

## Fichiers

| Fichier | Rôle |
|---|---|
| `src/robots-ia.ts` | Logique pure : saisie du domaine, adresses privées, lecture du `robots.txt`, verdicts. |
| `src/check.ts` | Côté réseau : requêtes protégées, vérification complète. |
| `cli.ts` | Ligne de commande. |
| `test/robots-ia.test.mjs` | Tests hors ligne, écrits comme des attaques. |

## Licence

MIT. Fait par [ZAOURI](https://www.zaouri.com), agence web, SEO et GEO à Marrakech. Le même contrôle fait partie de notre audit GEO.
