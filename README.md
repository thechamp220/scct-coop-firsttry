# SCCT Co-op First Try (v3.2.0 — Radmin VPN Ready-Check 2/2)

Client Windows autonome (WinForms, x86, .NET Framework 4.5+ intégré, zéro dépendance externe) pour jouer la campagne solo de **Splinter Cell: Chaos Theory** en coop sur **Radmin VPN** du premier coup, en pilotant [`scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) `v1.3.0`.

## Nouveautés v3.2.0

- **Diagnostic & verrouillage Radmin VPN** : détecte automatiquement l'adaptateur **Radmin VPN** (IPv4 `26.x.x.x` + état du service Windows `RvControlSvc`), le sélectionne en priorité absolue et bloque toute liaison accidentelle sur Ethernet/Wi-Fi (`192.168.x.x`, `10.x.x.x`).
- **Test réel bidirectionnel des 4 ports UDP sur Radmin VPN** : lorsque le jeu et l'enhancer sont fermés, le bouton **`2. Tester parite & ports`** envoie de vraies sondes UDP **aller ET retour** sur **9106 (parité)**, **9100 (découverte LAN)**, **9103 (jeu)** et **9104 (resync)** avec mesure RTT, perte de paquets et diagnostic exact du port/côté bloqué (pare-feu, profil réseau `Public`, antivirus). Les ports `9100/9103/9104` sont libérés dès la fin du test (et avant tout lancement du jeu).
- **Ready-Check 2/2 symétrique & continu** : échange complet en continu sur UDP `9106` avec bandeau temps réel (**`Joueur 1 (Toi) : OK | Joueur 2 (Ami) : OK | PARITE 2/2 PRETE`**), croisement exact `adapter_ip ↔ friend_ip`, vérification `inject_unicast`, synchronisation du rôle (**Hôte / Client**), parité live croisée (`live_bind == adapter_ip`, `live_cave_ip == IP ami`, hooks `3/3`, `NetVersion == 1.05.157`, `TickHz` / `PeriodDelta`) et hash des 7 packages coop critiques (`Echelon.u`, `Engine.u`, `Core.u`, `EchelonMenus.u`, `EchelonCharacter.u`, `EchelonIngredient.u`, `EchelonPattern.u`).
- **Audit & normalisation INI Windows 10/11** : sauvegarde automatique dans `_Ini_backup\` avant toute modification, plafonne `MAXFPS=60` (`[SIMULATION]`), désactive l'émulateur réseau (`USE_EMULATOR=false`) et aligne `UseFullscreen=False` / `StartupFullscreen` avec ou sans **`Fix Focus (Borderless)`** (dont `DisableAltTabFix=0` et `FPSLimit=60`). Préserve les clés dupliquées stock de `SplinterCell3.ini`.
- **Diagnostic live & rapport 2 joueurs** : barre télémétrie temps réel (`SessionState38`, `SyncEnginePtr`, `NegotiatedRate80`, `WarmupFlag`, `UserChk0/1`, `RTT Radmin`), alertes en cas de `scct_desync_dump*.txt`, chute de hooks ou perte UDP Radmin, et bouton **`Copier rapport (2 joueurs)`** vers le presse-papiers.

## Parcours guidé en 3 étapes (Radmin VPN — les 2 joueurs)

1. **Préparation** : placez **`SCCTFirstTry.exe`** dans le dossier de *Splinter Cell: Chaos Theory*, ouvrez **Steam** et rejoignez le même réseau **Radmin VPN** (`26.x.x.x`). Dans le client, cliquez sur **`1. Preparer / Reparer (Clean + INI)`** (validez l'UAC pare-feu si demandé). *Recommandé sur Windows 10/11 : cliquez aussi sur **`Fix Focus (Borderless) [Rec.]`** des deux côtés pour éviter les crashs Alt-Tab.*
2. **Parité 2/2 & Ports UDP** : vérifiez que la carte sélectionnée est **`[RADMIN VPN]`**, saisissez l'**IP Radmin (`26.x.x.x`) de votre ami**, choisissez votre rôle (**l'un en `Hote (Cree)`, l'autre en `Client (Rejoint)`**), puis cliquez sur **`2. Tester parite & ports`** jusqu'au bandeau vert **`PARITE 2/2 PRETE`**.
3. **Lancement** : cliquez sur **`3. LANCER / ATTACHER LE COOP`** *(ne lancez pas le jeu depuis Steam)*.
   - **Hôte** : une fois **`PRET LIVE (hooks 3/3 OK)`**, allez dans **Coop → Enhanced Coop → Créer**.
   - **Client** : attendez que l'Hôte soit prêt live, puis allez dans **Coop → Enhanced Coop → Rejoindre**.

## Compiler et vérifier depuis les sources

Sur Windows (utilise le compilateur `csc.exe` .NET Framework 4.5+ intégré avec `System.IO.Compression.dll`, `System.IO.Compression.FileSystem.dll` et `System.ServiceProcess.dll`, zéro SDK externe) :

```bat
build.bat
SCCTFirstTry.exe --check
SCCTFirstTry.exe --self-test
```

## Garde-fous préservés

- Quarantaine récursive `EnhancedSCCT` / `Remaster` (non destructive, backups horodatés).
- Préservation stricte des 3 fichiers sûrs de `WidescreenFix` (`msvfw32.dll`, `scripts\SplinterCellChaosTheory.WidescreenFix.asi/.ini`).
- Vérification SHA-256 épinglée des téléchargements (`scct_coop_enhancer-1.3.0.exe` et `WidescreenFix.zip`).
- Vérification des signatures binaires mémoire avant toute écriture (`WriteProcessMemory`).
- Restauration propre des backups (`_EnhancedSCCT_backup`, `_Remaster_backup`, `_Ini_backup`).

## Crédits

- [`sholtrop/scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) (`v1.3.0`) — cartes solo en coop et hooks réseau/resync.
- [`ThirteenAG/WidescreenFixesPack`](https://github.com/ThirteenAG/WidescreenFixesPack) — fix borderless anti-crash focus (extraction filtrée 3 fichiers uniquement).
- [`Joshhhuaaa/EnhancedSCCT`](https://github.com/Joshhhuaaa/EnhancedSCCT) — patch communautaire (sauvegardé/restaurable via `Restaurer backups`) et formule `PeriodDelta` (`CoopNetSync`).

> Aucun fichier propriétaire de *Splinter Cell: Chaos Theory* n'est redistribué dans ce dépôt.
