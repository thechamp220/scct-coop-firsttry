# SCCT Co-op First Try (v2.0.0)

Client Windows autonome (WinForms, x86, zéro dépendance externe) pour préparer, vérifier et lancer la campagne solo en coop de **Splinter Cell: Chaos Theory** en *first try*, en orchestrant [`scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) `v1.3.0` et un profil **Ultra-Stable Co-op** pour la DLL de [`SCCT-Repack`](https://github.com/dwojtasik/SCCT-Repack) `v2.1.0`.

## Fonctionnalités

- **Auto-détection du jeu** (Steam / GOG / registre Steam).
- **Installation et vérification de `scct_coop_enhancer-1.3.0.exe`** (téléchargement atomique `.tmp` + **SHA-256 épinglé**).
- **Désactivation sans perte** d’`EnhancedSCCT` (`dinput8.dll`, `plugins`, `Enhanced`) et des restes audio (`dsound.dll`, `dsoal-aldrv.dll`, `alsoft.ini`) vers `_EnhancedSCCT_backup\System`, avec bouton **Restaurer EnhancedSCCT**.
- **Pare-feu Windows automatisé** (via l’API COM `HNetCfg.FwPolicy2`, élévation UAC uniquement si besoin) pour `splintercell3.exe`, `scct_coop_enhancer-1.3.0.exe` et `SCCTFirstTry.exe`.
- **Test de parité en direct avec ton ami** sur **UDP `9106`** *avant* de lancer le jeu :
  - version du mod, hash SHA-256 de `scct_coop_enhancer-1.3.0.exe`, des cartes `*_COOP.scl`, de `Echelon.u`, `Engine.u` et `splintercell3.exe.bak` (ou `.prelaa.bak`),
  - absence d’`EnhancedSCCT`, Steam lancé, pare-feu OK, flag **LAA 4 Go**, état `AVIFIL32.dll` et clés risquées de `Remaster.ini`.
- **Support WireGuard / VPN L3** : sélection automatique de la carte réseau (`WireGuard`, `Radmin`, `ZeroTier`, `Tailscale`, `Hamachi`) + **injection unicast UDP `9100`** vérifiée par relecture mémoire (`ReadProcessMemory` avec retries) pour contourner l’absence de broadcast L2.
- **Anti-crash `Remaster 2.1.0` & mémoire 32-bit** :
  - bouton **Remaster ON/OFF** (`AVIFIL32.dll` ↔ `AVIFIL32.dll.disabled`),
  - bouton **Preset Remaster Ultra-Stable Co-op** (`Remaster_SafeCoop.ini`, réduit l’overhead VRAM de ~180–270 Mo à ~30–50 Mo et coupe le double affichage des dialogues / options gameplay risquées),
  - bouton **Basculer LAA 4 Go** (bit PE `0x0020` sur `splintercell3.exe` et `.bak`, avec sauvegarde `.prelaa.bak`).
- **Secours Code ami** (`--host` / `--join`) intégré.

## Utilisation rapide

1. Téléchargez `SCCTFirstTry.exe` depuis la dernière [Release](../../releases/latest) sur les deux PC (Windows 10/11).
2. *(Optionnel — visuels Remaster 2.1.0 compatibles coop)* : récupérez `remaster_patch_exe.exe` depuis [`dwojtasik/SCCT-Repack 2.1.0`](https://github.com/dwojtasik/SCCT-Repack/releases/tag/2.1.0) pour générer `System\AVIFIL32.dll`, puis copiez [`Remaster_SafeCoop.ini`](./Remaster_SafeCoop.ini) en `System\Remaster.ini`. *(Ne pas installer `UMD_Remastered.zip` UMD3 ni `EnhancedSCCT` dans le dossier coop : `scct_enhanced_coop v1.3.0` ne lit que le format UMD v1.)*
3. Ouvrez **Steam** sur les deux PC.
4. Lancez **`SCCTFirstTry.exe`** → cliquez sur **Tout vérifier / Réparer** (et **Basculer LAA 4 Go** sur les deux PC).
5. Saisissez l’IP VPN/LAN de votre ami → cliquez sur **Tester mon ami (parité)** jusqu’au vert, puis sur **LANCER LE COOP (LAN / VPN)**.
6. En jeu : **Coop → Enhanced Coop** (descendez en bas de la liste des missions pour la campagne solo).

### Précautions connues

- Bloquez tous les deux le jeu à **60 FPS** (pilote GPU ou RivaTuner).
- Désactivez les overlays D3D9 tiers (ReShade, Radeon Overlay, MSI Afterburner OSD).
- Évitez de recharger une **quicksave après redémarrage** du jeu (issue ouverte côté `scct_enhanced_coop`).

## Tunnel WireGuard VPS (optionnel)

Le script [`setup-vps-wireguard.sh`](./setup-vps-wireguard.sh) configure un réseau privé `10.8.0.0/24` (`MTU = 1380`) sur un VPS Ubuntu/Debian entre deux PC (`10.8.0.2` et `10.8.0.3`), sans router Internet par le VPS :

```bash
sudo bash setup-vps-wireguard.sh
```

Transférez ensuite `pc-enzo.conf` et `pc-ami.conf` par un canal sécurisé (ils contiennent vos clés privées).

## Compiler depuis les sources

Sur Windows (utilise le compilateur `csc.exe` .NET Framework 4.x intégré, zéro SDK à installer) :

```bat
build.bat
```

## Crédits & projets tiers

- [`sholtrop/scct_enhanced_coop`](https://github.com/sholtrop/scct_enhanced_coop) (v1.3.0) — mod coop campagne solo et hooks réseau/resync.
- [`dwojtasik/SCCT-Repack`](https://github.com/dwojtasik/SCCT-Repack) (v2.1.0) — DLL graphique `Remaster` (`AVIFIL32.dll`).
- [`Joshhhuaaa/EnhancedSCCT`](https://github.com/Joshhhuaaa/EnhancedSCCT) — patch communautaire (sauvegardé/désactivé automatiquement lors d’une session `scct_enhanced_coop`).

> Aucun fichier propriétaire de *Splinter Cell: Chaos Theory* n’est redistribué dans ce dépôt.
