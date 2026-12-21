# ZFS ACL Manager 2.0

This Webmin module audits and manages NFSv4 ACLs on FreeBSD ZFS datasets and paths. It supports baseline ACLs, individual user and group entries, and ZFS ACL properties. For the shell version, see [acl_manager](https://github.com/karmantyu/acl_manager).

Download the `.wbm.gz` file from [GitHub Releases](https://github.com/karmantyu/zfsACLmanager/releases) and install it through Webmin Configuration → Webmin Modules. Start with **Audit only** on a test dataset. Preview changes and back up ACLs before applying them.

A 2.0-s verzió a Webmin témájától függetlenül a CGI-válaszban küldi a felület JavaScript-kódját. A manager.js és progress.js fájlra továbbra is szükség van a szerveren. A Profiles mezői induláskor a mentett módokat vagy azok hiányában a sablon értékeit mutatják. Sablonváltáskor mindkét mód frissül. A könyvtáraknál a setgid bit is megadható, például 2775. A ténylegesen beolvasott célobjektum módja külön látható.

Webmin-modul FreeBSD NFSv4 ACL-ekhez. A felület angol nyelvű.

## Frissítés

Az index.cgi, apply.cgi, zfsaclmanager-lib.pl és lang/en fájlokkal együtt telepítsd a jobs-lib.pl, operations-lib.pl, manager.css, manager.js és progress.js fájlokat a modul könyvtárába. A CGI-fájlok Unix sorvégződéssel és futtatási joggal kerüljenek a szerverre. A Webmin saját könyvtárait hagyd változatlanul.

A modul Perl alatt a JSON::PP, Time::HiRes, Cwd és Fcntl modulokat használja. Az ACL-műveletek a FreeBSD getfacl és setfacl parancsaira épülnek. A modul.info korábbi Solaris-bejegyzése nem jelent ott ellenőrzött kompatibilitást.

## Használat

1. Válassz felcsatolt adatkészletet vagy adj meg abszolút útvonalat. A kézi útvonal az elsődleges. A futtató a szimbolikus hivatkozásokat nem követi.
2. Az Overview mutatja a célt és az aktuális ACL-t. Az alapértelmezett Audit only beolvassa a jogosultságokat. A jelentés az eltérő objektumokat és a hibákat tartalmazza.
3. A Permissions fülön balra a hozzáadható Samba-fiókok, jobbra az alap ACL-szabályhoz és a felhasználói műveletekhez kiválasztott nevek láthatók. Ha a Samba-lekérdezés nem ad találatot, a modul az smbuser csoportból próbál neveket olvasni. Az Include system users kapcsolóval a rendszerfiókok is megjelennek. Több nevet is kijelölhetsz. Az Add user és a Remove from list gombokkal vagy dupla kattintással módosíthatod a listát. Az Edit names manually alatt megmaradt a kézi bevitel.

   Az Update matrix külön művelet. Csak az Apply oszlopban kijelölt felhasználói és csoportos allow sorokra érvényes. A Remove ACE jelölés a kijelölt allow bejegyzést törli. Több azonos nevű allow sor esetén az adott objektum kimarad és hibát kap. Az öröklési jelzők közül az f, d, i és n szerkeszthető.
4. A Profiles fülön a sablonhoz egyedi fájl- és könyvtármód, tulajdonos, csoport és jail azonosítók rendelhetők. A Save profile a megadott néven elmenti ezeket, a felhasználólistát és a kijelölt mátrixsorokat. Meglévő profil másolásához töltsd be, majd mentsd új néven.
5. A ZFS fül Save dataset settings gombja azonnal írja az adatkészlet tulajdonságait. A profilválasztás és a névlista szerkesztése önmagában nem ment. A tulajdonos-felülbírálások és a mátrix csak a névvel mentett profil részei.
6. Írás előtt válaszd a Preview changes gombot. A POSIX- és ACL-módosítások előnézete a jelenlegi állapot alapján számolt terv. A chmod és a ZFS aclmode kölcsönhatása miatt az eredmény eltérhet. A Repair és Reset a teljes ACL-t újraépítheti, beleértve a külön csoportok és tiltások eltávolítását. A csak olvasó audit ugyanezt az alapszabályt ellenőrzi. Az üres felhasználólistát a modul elérhetőség esetén a csatolási pont ACL-jéből egészíti ki.
7. A Count first for ETA további bejárással számol százalékot és becsült hátralévő időt. A feldolgozás alatti fájlváltozások pontatlanná tehetik a becslést. A Cancel a következő ellenőrzési ponton leállítja a munkát. A korábbi módosítások megmaradnak.

## Előzmények és mentés

A History fülön a Clear history gomb a törölhető futások számát mutatja. Megerősítés után a saját fiókod listázott, lezárt futásait törli a naplókkal és jelentésekkel együtt. A futó feladatok, az ACL-mentések és a mentett profilok megmaradnak. Ha nincs törölhető futás, a gomb nem jelenik meg.

A History alatt a saját Webmin-fiókodhoz tartozó futások nyithatók meg. Az oldal elhagyása nem szakítja meg a feladatot. A modul egyszerre egy író feladatot vagy több olvasó feladatot enged. A jelentés szűrhető, oldalanként 50 sor látható. A JSON Lines export soronként egy négy elemű tömböt ad az útvonallal, megállapítással, eredeti és tervezett értékkel.

A Back up ACLs az eredeti sorrendet és numerikus azonosítókat tárolja. A sikeres mentés részleteinél a Preview restore és Restore ACLs használható. A modul azonos útvonalat, eszköz- és inode-azonosítót követel meg, majd írás után újraolvassa az ACL-t. A mentés fájltartalmat, tulajdonost és ZFS-tulajdonságot nem tartalmaz. A visszaállítás objektumonként zajlik, megszakítás után részleges lehet.

A Webmin modulkonfiguráció run_logs alkönyvtárában felhasználónként elkülönítve maradnak meg a profilok, jelentések és ACL-mentések. A Keep full log csak a részletes futási naplóra vonatkozik. A mentések és jelentések nagyok lehetnek, ezért figyeld a szabad helyet. A Delete job and files a kiválasztott futás mentését is törli.

## Ellenőrzés

A projekt gyökeréből a `prove t` paranccsal futtathatók a tesztek. A parancshívásokat és a Webmin-környezetet szimulálják.

FreeBSD-n először külön tesztadathalmazon ellenőrizd az alábbiakat.

- Legyen fájl, alkönyvtár, szóközt tartalmazó név, csoportos allow és külön deny bejegyzés.
- Audit és előnézet után a `getfacl -n` kimenete és a POSIX-mód maradjon változatlan.
- Készíts ACL-mentést, majd a mátrixban módosíts egy csoportot. Ellenőrizd a kiválasztott sor jogait, a többi sor sorrendjét és a tiltások megmaradását.
- Ellenőrizd az előzményeket és a visszaállítás előnézetét. Visszaállítás után hasonlítsd össze az eredeti és a visszaolvasott numerikus ACL-t.
- Próbáld ki a megszakítást, a párhuzamos indítást és egy külön csatolási pont kihagyását is.
