# SCCT Co-op First Try (v3.1.0 — First Try Clean)

Client Windows autonome (WinForms, x86, .NET Framework 4.5+ intégré) pour jouer la campagne solo de **Splinter Cell: Chaos Theory** en coop proprement sur **Radmin VPN / WireGuard / LAN**, en pilotant [`scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) `v1.3.0`.

## Nouveautés v3.1.0 (First Try Clean)

- **Détection & quarantaine complète d’`EnhancedSCCT`** : scanne récursivement `System\` (`dinput8.dll`, `plugins`, `Enhanced`, `EnhancedSCCT.asi/ini/log`, `scripts\EnhancedSCCT.*`, `msacm32.dll`, `Xidi*`) et préserve explicitement les 3 fichiers sûrs de Widescreen Fix (`msvfw32.dll`, `scripts\SplinterCellChaosTheory.WidescreenFix.asi/.ini`). Les backups existants ne sont jamais écrasés silencieusement.
- **Détection mémoire live `NetVersion` (`0x1096426D`) & modules chargés** : détecte immédiatement si `EnhancedSCCT` (cause des lobbies **grisés**) ou `Remaster 2.1.0` (`AVIFIL32.dll`) est déjà chargé dans un `splintercell3.exe` ouvert, refuse d’attacher un jeu pollué et alerte clairement dans la parité UDP `9106`.
- **Parité UDP `9106` complète, symétrique & rétro-compatible `v3.0.0`** : rafraîchit aussi les conflits disque à chaque ping, compare `exe_hash` + `exe_bak_hash`, vérifie l’état live même lorsqu’un seul jeu tourne, et signale proprement les champs absents chez un ami encore en `v3.0.0`.
- **Patchs mémoire réversibles** : unpatch propre **60 Hz → 35 Hz (`RestoreCoopTickRate35`)** et désactivation **`ClearDirectPeer`** *(sur un jeu déjà ouvert, cochez/décochez l’option puis recliquez sur **`3. LANCER / ATTACHER LE COOP`** pour l’appliquer)*, plus détection des doubles instances `splintercell3` et nettoyage propre des enhancers orphelins.
- **Installateur optionnel 1-clic `Fix Focus (Borderless)`** : télécharge le pack officiel ThirteenAG `WidescreenFixesPack` (`scct`), valide et extrait **uniquement** les 3 fichiers sûrs (`msvfw32.dll` + `WidescreenFix.asi/.ini` — jamais `dinput8.dll`, `dsound.dll`, `msacm32.dll` ni `Xidi`) et applique une configuration borderless anti-crash Alt-Tab (`ResX=0`, `ResY=0`, `FPSLimit=60`, `DoNotNotifyOnTaskSwitch=1`, `LightSyncRGB=0`). Les 2 joueurs doivent matcher (`wsf_ok` / `wsf_hash`).

## Utilisation en 3 étapes (les 2 joueurs)

1. Téléchargez **`SCCTFirstTry.exe`** depuis la [dernière Release](https://github.com/thechamp220/scct-coop-firsttry/releases/latest) et placez-le dans le dossier racine de *Splinter Cell: Chaos Theory*.
2. Ouvrez **Steam** et votre VPN (**Radmin VPN**, WireGuard, ZeroTier ou Tailscale).
3. Lancez **`SCCTFirstTry.exe`** :
   - **Étape 1** : cliquez sur **`1. Preparer / Reparer (Clean)`** (validez l’UAC pare-feu si demandé). *(Optionnel anti-crash Alt-Tab : cliquez sur **`Fix Focus (Borderless)`** — à installer idéalement des deux côtés.)*
   - **Étape 2** : saisissez l’**IP VPN de votre ami** → cliquez sur **`2. Tester parite (ami)`** jusqu’au vert.
   - **Étape 3** : cliquez sur **`3. LANCER / ATTACHER LE COOP`** *(ne lancez pas le jeu depuis Steam)*. Attendez **`PRET LIVE (hooks 3/3 OK)`**, puis allez dans **Coop → Enhanced Coop** *(descendez en bas de la liste pour les missions solo)*.

## Compiler depuis les sources

Sur Windows (utilise le compilateur `csc.exe` .NET Framework 4.5+ intégré avec `System.IO.Compression.dll` et `System.IO.Compression.FileSystem.dll`, zéro SDK externe à installer) :

```bat
build.bat
```

## Crédits

- [`sholtrop/scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) (`v1.3.0`) — cartes solo en coop et hooks réseau/resync.
- [`ThirteenAG/WidescreenFixesPack`](https://github.com/ThirteenAG/WidescreenFixesPack) — fix borderless anti-crash focus (extraction filtrée 3 fichiers uniquement).
- [`Joshhhuaaa/EnhancedSCCT`](https://github.com/Joshhhuaaa/EnhancedSCCT) — patch communautaire (sauvegardé/restaurable via `Restaurer backups`) et formule `PeriodDelta` (`CoopNetSync`).

> Aucun fichier propriétaire de *Splinter Cell: Chaos Theory* n’est redistribué dans ce dépôt.
