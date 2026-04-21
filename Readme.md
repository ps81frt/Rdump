# RDUMP + CDB 
---
## Installation — CDB (via Windows SDK) + LinuxToolsOnWindows
 
CDB ne s'installe plus seul, il vient avec le **Windows SDK**.
 
Télécharge : https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/
 
Dans l'installeur, coche **uniquement** :
```
✅ Debugging Tools for Windows
```
 
Résultat :
```
C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\
├── cdb.exe
├── windbg.exe
├── kd.exe
└── ntsd.exe
```
 
Ajouter au PATH :
```powershell
setx PATH "%PATH%;C:\Program Files (x86)\Windows Kits\10\Debuggers\x64" /M
```
 
Vérifier :
```powershell
cdb -version
```
## Linux tools:
> ⚠️ Nécessite grep — installer LinuxToolsOnWindows avant (voir section Installation)

```powershell
New-Item -ItemType Directory -Path "C:\Tools\LinuxToolOn-Windows" -Force
iwr -Uri "https://github.com/ps81frt/LinuxToolsOnWindows/releases/latest/download/LinuxToolOn-Windows.zip" -OutFile "$env:TEMP\LinuxToolOn-Windows.zip"
Expand-Archive "$env:TEMP\LinuxToolOn-Windows.zip" -DestinationPath "C:\Tools\LinuxToolOn-Windows" -Force
Remove-Item "$env:TEMP\LinuxToolOn-Windows.zip" -Force
setx PATH "$env:PATH;C:\Tools\LinuxToolOn-Windows"
```

---

## Fonction PowerShell — `$PROFILE`

```powershell
function Rdump {
    if (-not $args[0]) {
        $path = (Read-Host "Chemin du .dmp").Trim('"')
    } else {
        $path = $args[0]
    }
    cdb -z $path -c "!analyze -v; q" 2>$null | grep -E "IMAGE_NAME|FAILURE_BUCKET|SYMBOL_NAME|BUGCHECK_CODE|PROCESS_NAME|STACK_TEXT|MODULE_NAME|DEFAULT_BUCKET_ID|FAILURE_ID_HASH|EXCEPTION_CODE"
}
Write-Host "Rdump <path.dmp>  Analyse un minidump BSOD et retourne le driver coupable"
```

## 1. Lire le dump avec Rdump


```powershell
Rdump C:\Windows\Minidump\042126-10578-01.dmp
```

> **Rdump** = outil rapide pour extraire les infos clés d'un minidump sans ouvrir CDB.
> Donne le bugcheck code, le process fautif, et surtout le `SYMBOL_NAME`.

```
BUGCHECK_CODE:  ef
PROCESS_NAME:  svchost.exe
SYMBOL_NAME:  nt!PspCatchCriticalBreak+128   ← fonction + offset en hexa
MODULE_NAME: nt
IMAGE_NAME:  ntkrnlmp.exe
FAILURE_BUCKET_ID:  0xEF_svchost.exe_BUGCHECK_CRITICAL_PROCESS_fcaee080_nt!PspCatchCriticalBreak
FAILURE_ID_HASH:  {ca32801f-97e1-4f34-9912-7c1b6af54b9d}
```

---

## 2. Ouvrir le dump dans CDB

```powershell
cdb -z "C:\Windows\Minidump\042126-10578-01.dmp"
```

> **cdb** = débogueur Microsoft en ligne de commande (même moteur que WinDbg).
> `-z` = charge un fichier dump sans lancer de processus live.

```
Mini Kernel Dump File: Only registers and stack trace are available
Kernel base = 0xfffff807`e4200000
PsLoadedModuleList = 0xfffff807`e50f50c0
```

---

## 3. Vérifier que le module nt est chargé — `lm m`

```
4: kd> lm m nt
```

> **lm** = *List Modules* — liste les modules chargés en mémoire.
> **m nt** = filtre sur le module dont le nom contient `nt`.
> Confirme que les symboles PDB sont bien chargés.

```
fffff807`e4200000 fffff807`e5650000   nt   (pdb symbols)
```

→ `(pdb symbols)` = symboles chargés ✅
→ base du module nt = `fffff807e4200000`

---

## 4. ⚠️ Le piège — `nt+0x128` ≠ `PspCatchCriticalBreak+0x128`

On lit dans Rdump : `nt!PspCatchCriticalBreak+128`
On voit `nt!` et on calcule naïvement : base du module + offset.

```powershell
"{0:X}" -f (0xfffff807e4200000 + 0x128)
# → FFFFF807E4200128   ← FAUX
```

```
4: kd> u FFFFF807E4200128
nt!HalpPciMmConfigWriteHandlers <PERF> (nt+0x128):
fffff807`e4200128 0b02            or      eax,dword ptr [rdx]
fffff807`e420012a 0e              ???          ← opcode invalide = on est dans des DONNÉES, pas du code
fffff807`e420012b 260030          add     byte ptr es:[rax],dh
fffff807`e420012e aa              stos    byte ptr [rdi]
fffff807`e420012f 0000            add     byte ptr [rax],al
fffff807`e4200131 a01e0000a05d00a0b3 mov   al,byte ptr [B3A0005DA000001Eh]
fffff807`e420013a b400            mov     ah,0
fffff807`e420013c 0010            add     byte ptr [rax],dl
```

> Le label `(nt+0x128)` affiché par CDB = juste la position relative dans le module.
> Ce n'est PAS le symbole du crash. On est tombé dans une table de handlers PCI (données).
> Le `???` et les instructions sans sens confirment qu'on désassemble des octets qui ne sont pas du code.

---

### Pourquoi `nt!` trompe

```
nt!PspCatchCriticalBreak+128
│                            │
│                            └─ offset depuis la FONCTION  ← c'est ça qui compte
└─ "nt!" = juste le namespace/module d'appartenance, pas la base de calcul
```

Le module `nt` commence à `fffff807e4200000`.
La fonction `PspCatchCriticalBreak` commence à `fffff807e4978eb8` — **7 Mo plus loin** dans le kernel.
Ce sont deux adresses complètement différentes.

---

## 5. Résoudre l'adresse exacte de la fonction — `ln`

```
4: kd> ln nt!PspCatchCriticalBreak
```

> **ln** = *List Nearest* — résout un symbole et affiche son adresse absolue exacte.
> Affiche aussi la fonction suivante (utile pour connaître la taille implicite).

```
(fffff807`e4978eb8)   nt!PspCatchCriticalBreak   |   (fffff807`e4979060)   nt!PspFreezeProcessWorker
```

→ base de `PspCatchCriticalBreak` = `fffff807e4978eb8`

---

## 6. Bon calcul — base fonction + offset

```powershell
"{0:X}" -f (0xfffff807e4978eb8 + 0x128)
# → FFFFF807E4978FE0   ← CORRECT
```

> **`"{0:X}" -f`** = formatage PowerShell en hexadécimal majuscule.
> `{0:X}` = premier argument affiché en hexa. Équivalent de `printf("%X", ...)` en C.


<p align="center">
<img src="ksnip_20260422-005149.png" alt="calcul" >
</p>

---

## 7. Désassembler à l'adresse — `u`

```
4: kd> u nt!PspCatchCriticalBreak+0x128
```

> **u** = *Unassemble* — désassemble les instructions à partir d'une adresse.
> Fonctionne avec symbole+offset ou adresse brute, résultat identique.

```
nt!PspCatchCriticalBreak+0x128:
fffff807`e4978fe0 cc              int     3          ← opcode propre = on est dans du vrai code
fffff807`e4978fe1 488bcd          mov     rcx,rbp
fffff807`e4978fe4 e89703bdff      call    nt!PsGetServerSiloGlobals
fffff807`e4978fe9 488bd8          mov     rbx,rax
fffff807`e4978fec 33c0            xor     eax,eax
fffff807`e4978fee f0440fb1a33c050000 lock cmpxchg dword ptr [rbx+53Ch],r12d
fffff807`e4978ff7 7524            jne     nt!PspCatchCriticalBreak+0x165
fffff807`e4978ff9 4983c9ff        or      r9,0FFFFFFFFFFFFFFFFh
```

> `cc` = opcode `int 3` = breakpoint matériel = crash intentionnel de Windows
> parce qu'un processus critique (svchost.exe) est mort.
> Code cohérent, instructions propres = on est au bon endroit ✅

---

## Comparatif final

| Calcul | Base | Résultat | Désassemblage |
|--------|------|----------|---------------|
| `0xfffff807e4200000 + 0x128` | module nt | `FFFFF807E4200128` | ❌ table PCI, `???`, garbage |
| `0xfffff807e4978eb8 + 0x128` | fonction `ln` | `FFFFF807E4978FE0` | ✅ `int 3`, code propre |

---

## Workflow complet

```powershell
# 1. Extraire les infos du dump
Rdump dump.dmp
#    → noter SYMBOL_NAME : nt!PspCatchCriticalBreak+128

# 2. Ouvrir dans le débogueur
cdb -z dump.dmp

# 3. Vérifier que nt est chargé avec ses symboles
lm m nt

# 4. Résoudre la base EXACTE de la fonction (pas du module)
ln nt!PspCatchCriticalBreak
#    → récupérer l'adresse entre parenthèses

# 5. Désassembler à l'offset indiqué par Rdump
u nt!PspCatchCriticalBreak+0x128
```

---

## Résumé des commandes

| Commande | Rôle |
|----------|------|
| `Rdump dump.dmp` | Lecture rapide du dump hors débogueur |
| `cdb -z dump.dmp` | Ouverture du dump dans le débogueur |
| `lm m nt` | Vérifie que le module nt est chargé + donne sa base |
| `ln nt!Fonction` | Donne l'adresse absolue exacte de la fonction |
| `"{0:X}" -f (base + offset)` | Calcule l'adresse finale en hexa (PowerShell) |
| `u adresse` | Désassemble le code à cette adresse |

# UTILISATION RAPIDE:

```powershell
function Rdump-Auto {
    if (-not $args[0]) {
        $path = (Read-Host "Chemin du .dmp").Trim('"')
    } else {
        $path = $args[0]
    }

    # Analyse rapide
    $result = cdb -z $path -c "!analyze -v; q" 2>$null | grep -E "IMAGE_NAME|FAILURE_BUCKET|SYMBOL_NAME|BUGCHECK_CODE|PROCESS_NAME|STACK_TEXT|MODULE_NAME|DEFAULT_BUCKET_ID|FAILURE_ID_HASH|EXCEPTION_CODE"
    $result

    # Extraire le SYMBOL_NAME
    $symbol = ($result | grep "SYMBOL_NAME") -replace "SYMBOL_NAME:\s*", ""

    # Proposer la suite
    $choice = Read-Host "`nContinuer l'analyse dans CDB ? (o/n)"
    if ($choice -eq "o") {
        if ($symbol) {
            $parts  = $symbol.Trim() -split "\+"
            $func   = $parts[0]
            $offset = "0x" + $parts[1]
            Write-Host "`n→ Symbole détecté : $func + $offset" -ForegroundColor Cyan
            cdb -z $path -c "lm m nt; ln $func; u $func+$offset; q" 2>$null
        } else {
            Write-Host "Pas de SYMBOL_NAME trouvé, ouverture CDB interactif..." -ForegroundColor Yellow
            cdb -z $path
        }
    }
}
Write-Host "Rdump <path.dmp>  Analyse un minidump BSOD et retourne le driver coupable"

```