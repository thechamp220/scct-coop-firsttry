# SCCT Co-op First Try (v3.0.0 — Clean)

Client Windows autonome (WinForms, x86, zéro dépendance) pour jouer la campagne solo de **Splinter Cell: Chaos Theory** en coop proprement sur **Radmin VPN / WireGuard / LAN**, en pilotant [`scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) `v1.3.0`.

## Pourquoi la v3.0.0 (Clean) ?

Cette refonte supprime tout ce qui créait des désynchronisations en début de mission :

- **Zéro conflit `Remaster 2.1.0` (`AVIFIL32.dll`)** : automatiquement sauvegardé hors de `System\` (avec `Remaster.ini` et `System\Localization\`) pour éviter ses hooks `ULevel::Tick` / `Actor::Tick` / `_controlfp(_PC_53)` et les clés `<?INT?...?>`.
- **Exécutable stock propre** : retire le flag LAA (`0x0020`) et restaure `splintercell3.exe.bak` d’origine pour garantir 100 % de parité binaire et un `--restore` propre.
- **Un seul bouton intelligent `3. LANCER / ATTACHER LE COOP`** : lance le jeu via `scct_coop_enhancer-1.3.0.exe --lan --resync --bind-ip <IP>`, ou s’attache automatiquement (`--attach --pid`) si le jeu a déjà été lancé par Steam. Vérifie ensuite en mémoire que les **3 hooks critiques** (`TraceCmp`, `SoundWait`, `SpeechWait`) et `BindIP` sont actifs.
- **Parité UDP `9106` toujours fraîche** : rafraîchit l’état live à chaque ping (`live_hooks`, `live_bind`, `live_tick`, `live_delta`, `remaster_on`, `laa`, `audio_lang` depuis `Settings.ini`).
- **Config mémorisée (`SCCTFirstTry.cfg`)** : sauvegarde l’IP de votre ami, la carte réseau et vos options (plus de retour à `10.8.0.3`), et bloque l’injection unicast si l’IP ami n’est pas sur le même réseau VPN.
- **Option `Coop 60 Hz` propre (désactivée par défaut)** : démarre en **35 Hz vanilla** pour garantir le premier lancement, et permet d’activer le débridage mémoire **60 Hz (`PeriodDelta`)** ensemble une fois validé.
- **Journal temps réel** : écrit `System\scct_live_stats.log` (remis à neuf à chaque session) et signale automatiquement tout `System\scct_desync_dump*.txt`.

## Utilisation en 3 étapes (les 2 joueurs)

1. Téléchargez **`SCCTFirstTry.exe`** depuis la [dernière Release](../../releases/latest) et placez-le dans le dossier racine de *Splinter Cell: Chaos Theory*.
2. Ouvrez **Steam** et votre VPN (**Radmin VPN**, WireGuard, ZeroTier ou Tailscale).
3. Lancez **`SCCTFirstTry.exe`** :
   - **Étape 1** : cliquez sur **`1. Preparer / Reparer (Clean)`** (validez l’UAC pare-feu si demandé).
   - **Étape 2** : saisissez l’**IP VPN de votre ami** → cliquez sur **`2. Tester parite (ami)`** jusqu’au vert.
   - **Étape 3** : cliquez sur **`3. LANCER / ATTACHER LE COOP`** *(ne lancez pas le jeu depuis Steam)*. Attendez **`PRET LIVE (hooks 3/3 OK)`**, puis allez dans **Coop → Enhanced Coop** *(descendez en bas de la liste pour les missions solo)*.

## Compiler depuis les sources

Sur Windows (utilise le compilateur `csc.exe` .NET Framework 4.x intégré, zéro SDK à installer) :

```bat
build.bat
```

## Crédits

- [`sholtrop/scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) (`v1.3.0`) — cartes solo en coop et hooks réseau/resync.
- [`Joshhhuaaa/EnhancedSCCT`](https://github.com/Joshhhuaaa/EnhancedSCCT) — patch communautaire (sauvegardé/restaurable via `Restaurer backups`) et formule `PeriodDelta` (`CoopNetSync`).

> Aucun fichier propriétaire de *Splinter Cell: Chaos Theory* n’est redistribué dans ce dépôt.
