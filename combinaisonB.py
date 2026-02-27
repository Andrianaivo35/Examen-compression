
import os
import sys
import time
import struct
import hashlib
from collections import Counter
from multiprocessing import Pool, cpu_count
from typing import Tuple, Dict, List

def calculer_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def afficher_separateur(titre: str = ""):
    if titre:
        print(f"{titre}")
    else:
        print("-" * 70)


def bwt_transform_block(data: bytes) -> Tuple[bytes, int]:
    s = data + b'\x00'
    n = len(s)
    doubled = s + s
    indices = sorted(range(n), key=lambda i: doubled[i:i + n])
    index_original = indices.index(0)
    bwt = bytes(s[(i - 1) % n] for i in indices)
    return bwt, index_original


def bwt_transform(data: bytes) -> Tuple[List[bytes], List[int]]:
    BLOCK_SIZE = 4 * 1024
    blocs = [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
    print(f" {len(blocs)} blocs de 4 Ko — {cpu_count()} cœurs utilisés")
    with Pool(processes=cpu_count()) as pool:
        resultats = pool.map(bwt_transform_block, blocs)
    return [r[0] for r in resultats], [r[1] for r in resultats]


def bwt_inverse_block(args: Tuple[bytes, int]) -> bytes:
    bwt_data, index_original = args
    n = len(bwt_data)
    compte = [0] * 256
    for b in bwt_data:
        compte[b] += 1
    debut = [0] * 256
    total = 0
    for i in range(256):
        debut[i] = total
        total += compte[i]
    T = [0] * n
    vus = [0] * 256
    for i in range(n):
        b = bwt_data[i]
        T[i] = debut[b] + vus[b]
        vus[b] += 1
    resultat = bytearray(n)
    idx = index_original
    for i in range(n - 1, -1, -1):
        resultat[i] = bwt_data[idx]
        idx = T[idx]
    return bytes(resultat[:-1])


def bwt_inverse(bwt_blocks: List[bytes], indices: List[int]) -> bytes:
    with Pool(processes=cpu_count()) as pool:
        blocs = pool.map(bwt_inverse_block, list(zip(bwt_blocks, indices)))
    return b''.join(blocs)


def lzw_compress(data: bytes) -> List[int]:
    dictionnaire = {bytes([i]): i for i in range(256)}
    index_suivant = 256
    sequence = b""
    codes = []
    for byte in data:
        sequence_temp = sequence + bytes([byte])
        if sequence_temp in dictionnaire:
            sequence = sequence_temp
        else:
            codes.append(dictionnaire[sequence])
            if index_suivant < 65536:
                dictionnaire[sequence_temp] = index_suivant
                index_suivant += 1
            sequence = bytes([byte])
    if sequence:
        codes.append(dictionnaire[sequence])
    return codes


def lzw_decompress(codes: List[int]) -> bytes:
    dictionnaire = {i: bytes([i]) for i in range(256)}
    index_suivant = 256
    if not codes:
        return b""
    resultat = bytearray()
    sequence_precedente = dictionnaire[codes[0]]
    resultat.extend(sequence_precedente)
    for code in codes[1:]:
        if code in dictionnaire:
            sequence_actuelle = dictionnaire[code]
        else:
            sequence_actuelle = sequence_precedente + sequence_precedente[:1]
        resultat.extend(sequence_actuelle)
        if index_suivant < 65536:
            dictionnaire[index_suivant] = sequence_precedente + sequence_actuelle[:1]
            index_suivant += 1
        sequence_precedente = sequence_actuelle
    return bytes(resultat)



PRECISION    = 32
ENTIER_MAX   = (1 << PRECISION)
DEMI_ENTIER  = (1 << (PRECISION - 1))
QUART_ENTIER = (1 << (PRECISION - 2))
MAX_VAL      = ENTIER_MAX - 1

ARITH_BLOCK_SIZE = 500_000


def _construire_cumul(frequences: Dict[int, int], total: int
                      ) -> Tuple[Dict[int, Tuple[int, int]], List[Tuple[int, int, int]]]:
    symboles = sorted(frequences.keys())
    cumul = {}
    acc = 0
    for sym in symboles:
        lo = acc
        acc += frequences[sym]
        cumul[sym] = (lo, acc)
    table_tri = sorted((lo, hi, sym) for sym, (lo, hi) in cumul.items())
    return cumul, table_tri


def _arith_compress_bloc(bloc: List[int]) -> Tuple[bytes, Dict[int, int], int, int]:
    frequences = dict(Counter(bloc))
    total = len(bloc)
    cumul, _ = _construire_cumul(frequences, total)

    bas = 0
    haut = MAX_VAL
    bits_en_attente = 0
    flux_bits = []

    def emettre(bit):
        nonlocal bits_en_attente
        flux_bits.append(bit)
        for _ in range(bits_en_attente):
            flux_bits.append(1 - bit)
        bits_en_attente = 0

    for code in bloc:
        largeur = haut - bas + 1
        cum_lo, cum_hi = cumul[code]
        new_haut = bas + largeur * cum_hi // total - 1
        new_bas  = bas + largeur * cum_lo // total
        bas  = new_bas
        haut = new_haut

        while True:
            if haut < DEMI_ENTIER:
                emettre(0)
                bas  = bas << 1
                haut = (haut << 1) | 1
            elif bas >= DEMI_ENTIER:
                emettre(1)
                bas  = (bas - DEMI_ENTIER) << 1
                haut = ((haut - DEMI_ENTIER) << 1) | 1
            elif bas >= QUART_ENTIER and haut < 3 * QUART_ENTIER:
                bits_en_attente += 1
                bas  = (bas - QUART_ENTIER) << 1
                haut = ((haut - QUART_ENTIER) << 1) | 1
            else:
                break

    bits_en_attente += 1
    if bas < QUART_ENTIER:
        emettre(0)
    else:
        emettre(1)

    nb_bits = len(flux_bits)
    padding = (8 - nb_bits % 8) % 8
    flux_bits.extend([0] * padding)

    flux_bytes = bytearray()
    for i in range(0, len(flux_bits), 8):
        octet = 0
        for j in range(8):
            octet = (octet << 1) | flux_bits[i + j]
        flux_bytes.append(octet)

    return bytes(flux_bytes), frequences, total, nb_bits


def _arith_decompress_bloc(args) -> List[int]:
    flux_bytes, frequences, total, nb_bits, longueur = args
    cumul, table_tri = _construire_cumul(frequences, total)

    bits = []
    for octet in flux_bytes:
        for shift in range(7, -1, -1):
            bits.append((octet >> shift) & 1)
    bits = bits[:nb_bits]
    while len(bits) < nb_bits + PRECISION:
        bits.append(0)

    valeur = 0
    for i in range(PRECISION):
        valeur = (valeur << 1) | bits[i]
    pos = PRECISION

    bas  = 0
    haut = MAX_VAL
    codes = []

    for _ in range(longueur):
        largeur = haut - bas + 1
        val_norm = ((valeur - bas + 1) * total - 1) // largeur
        if val_norm >= total:
            val_norm = total - 1
        if val_norm < 0:
            val_norm = 0

        g, d = 0, len(table_tri) - 1
        sym_trouve = table_tri[-1][2]
        while g <= d:
            m = (g + d) // 2
            lo, hi, sym = table_tri[m]
            if val_norm < lo:
                d = m - 1
            elif val_norm >= hi:
                g = m + 1
            else:
                sym_trouve = sym
                break

        codes.append(sym_trouve)
        cum_lo, cum_hi = cumul[sym_trouve]
        haut = bas + largeur * cum_hi // total - 1
        bas  = bas + largeur * cum_lo // total

        while True:
            if haut < DEMI_ENTIER:
                bas    = bas << 1
                haut   = (haut << 1) | 1
                valeur = (valeur << 1) | (bits[pos] if pos < len(bits) else 0)
                pos += 1
            elif bas >= DEMI_ENTIER:
                bas    = (bas - DEMI_ENTIER) << 1
                haut   = ((haut - DEMI_ENTIER) << 1) | 1
                valeur = ((valeur - DEMI_ENTIER) << 1) | (bits[pos] if pos < len(bits) else 0)
                pos += 1
            elif bas >= QUART_ENTIER and haut < 3 * QUART_ENTIER:
                bas    = (bas - QUART_ENTIER) << 1
                haut   = ((haut - QUART_ENTIER) << 1) | 1
                valeur = ((valeur - QUART_ENTIER) << 1) | (bits[pos] if pos < len(bits) else 0)
                pos += 1
            else:
                break

    return codes


def arithmetique_compress(codes_lzw: List[int]) -> List[Tuple]:
    blocs_codes = [
        codes_lzw[i:i + ARITH_BLOCK_SIZE]
        for i in range(0, len(codes_lzw), ARITH_BLOCK_SIZE)
    ]
    nb_blocs = len(blocs_codes)
    print(f"{nb_blocs} blocs arithmétiques de {ARITH_BLOCK_SIZE:,} codes max")

    resultats = []
    for idx, bloc in enumerate(blocs_codes, 1):
        if idx % 5 == 0 or idx == nb_blocs:
            print(f"      Bloc {idx}/{nb_blocs}...", end='\r')
        resultats.append(_arith_compress_bloc(bloc))
    print()
    return resultats


def arithmetique_decompress(blocs_meta: List[Tuple], longueurs: List[int]) -> List[int]:
    print(f"{len(blocs_meta)} blocs à décompresser — {cpu_count()} cœurs")
    args = [
        (flux, freq, total, nb_bits, lon)
        for (flux, freq, total, nb_bits), lon in zip(blocs_meta, longueurs)
    ]
    with Pool(processes=cpu_count()) as pool:
        resultats = pool.map(_arith_decompress_bloc, args)
    codes = []
    for bloc in resultats:
        codes.extend(bloc)
    return codes


def _sauvegarder_compact(fichier: str, bwt_blocks: List[bytes],
                         indices_bwt: List[int],
                         blocs_arith: List[Tuple],
                         longueurs_blocs: List[int],
                         hash_original: str,
                         nom_original: str):
    with open(fichier, 'wb') as f:
        nb_bwt = len(bwt_blocks)
        nb_arith = len(blocs_arith)
        nom_bytes = nom_original.encode('utf-8')
        hash_bytes = bytes.fromhex(hash_original)

        f.write(struct.pack('<II', nb_bwt, nb_arith))
        f.write(hash_bytes)  # 32 bytes
        f.write(struct.pack('<H', len(nom_bytes)))
        f.write(nom_bytes)

        for i in range(nb_bwt):
            f.write(struct.pack('<IH', indices_bwt[i], len(bwt_blocks[i])))

        for i in range(nb_arith):
            flux_bytes, frequences, total, nb_bits = blocs_arith[i]
            longueur = longueurs_blocs[i]
            nb_sym = len(frequences)

            f.write(struct.pack('<IIIIH', longueur, total, nb_bits,
                                len(flux_bytes), nb_sym))
            for sym, freq in sorted(frequences.items()):
                f.write(struct.pack('<HI', sym, freq))
            f.write(flux_bytes)


def _charger_compact(fichier: str) -> dict:
    with open(fichier, 'rb') as f:

        nb_bwt, nb_arith = struct.unpack('<II', f.read(8))
        hash_bytes = f.read(32)
        hash_original = hash_bytes.hex()
        nom_len = struct.unpack('<H', f.read(2))[0]
        nom_original = f.read(nom_len).decode('utf-8')


        indices_bwt = []
        tailles_blocs_bwt = []
        for _ in range(nb_bwt):
            idx, taille = struct.unpack('<IH', f.read(6))
            indices_bwt.append(idx)
            tailles_blocs_bwt.append(taille)

        blocs_arith = []
        longueurs_blocs = []
        for _ in range(nb_arith):
            header = f.read(4 + 4 + 4 + 4 + 2)  # 18 bytes
            longueur, total, nb_bits, taille_flux, nb_sym = struct.unpack(
                '<IIIIH', header)
            longueurs_blocs.append(longueur)

            frequences = {}
            for _ in range(nb_sym):
                sym, freq = struct.unpack('<HI', f.read(6))
                frequences[sym] = freq

            flux_bytes = f.read(taille_flux)
            blocs_arith.append((flux_bytes, frequences, total, nb_bits))

    return {
        'indices_bwt'      : indices_bwt,
        'tailles_blocs_bwt': tailles_blocs_bwt,
        'blocs_arith'      : blocs_arith,
        'longueurs_blocs'  : longueurs_blocs,
        'hash_original'    : hash_original,
        'nom_original'     : nom_original
    }


def compresser(fichier_entree: str) -> Tuple[str, dict]:
    afficher_separateur("Compression B : BWT + LZW + ARITHMETIQUE")

    if not os.path.exists(fichier_entree):
        print(f"Le fichier '{fichier_entree}' n'existe pas.")
        return None, None

    taille_mo = os.path.getsize(fichier_entree) / (1024 * 1024)
    if taille_mo <= 100:
        print(f"Taille minimale non atteinte ! ({taille_mo:.2f} Mo, min > 100 Mo)")
        return None, None

    print(f"Fichier : {fichier_entree}")
    print(f"Taille  : {taille_mo:.2f} Mo")
    debut_total = time.time()

    print("\nLecture du fichier...")
    with open(fichier_entree, 'rb') as f:
        data_originale = f.read()
    taille_originale = len(data_originale)
    hash_original = calculer_hash(data_originale)
    print(f"{taille_originale:,} bytes lus")

    # Etape 1: BWT
    print("\nEtape 1/3 : BWT (Burrows-Wheeler Transform)")
    t1 = time.time()
    bwt_blocks, indices_bwt = bwt_transform(data_originale)
    bwt_data = b''.join(bwt_blocks)
    print(f"{len(bwt_blocks):,} blocs  —  {time.time() - t1:.2f}s")

    # Etape 2: LZW
    print("\nEtape 2/3 : LZW (Lempel-Ziv-Welch)")
    t2 = time.time()
    codes_lzw = lzw_compress(bwt_data)
    print(f"{len(bwt_data):,} bytes → {len(codes_lzw):,} codes  —  {time.time() - t2:.2f}s")

    # Etape 3: Codage arithmétique
    print("\nEtape 3/3 : Codage Arithmétique (blocs de 500K)")
    t3 = time.time()
    blocs_arith = arithmetique_compress(codes_lzw)
    longueurs_blocs = [
        min(ARITH_BLOCK_SIZE, len(codes_lzw) - i * ARITH_BLOCK_SIZE)
        for i in range(len(blocs_arith))
    ]
    total_bytes_arith = sum(len(b[0]) for b in blocs_arith)
    print(f"{len(codes_lzw):,} codes → {total_bytes_arith:,} bytes  —  {time.time() - t3:.2f}s")

    fichier_compresse = fichier_entree + ".compressed_arith"
    print("\nSauvegarde binaire compacte...")
    _sauvegarder_compact(
        fichier_compresse, bwt_blocks, indices_bwt,
        blocs_arith, longueurs_blocs,
        hash_original, os.path.basename(fichier_entree)
    )

    taille_compressee = os.path.getsize(fichier_compresse)
    taux = (1 - taille_compressee / taille_originale) * 100
    duree = time.time() - debut_total

    print(f"Fichier : {fichier_compresse}")
    print(f"Taille  : {taille_compressee:,} bytes ({taille_compressee/1024/1024:.2f} Mo)")
    print(f"Taux    : {taux:.2f}%")

    return fichier_compresse, {
        'taille_originale' : taille_originale,
        'taille_compressee': taille_compressee,
        'taux_compression' : taux,
        'temps_compression': duree,
        'fichier_compresse': fichier_compresse
    }


def decompresser(fichier_compresse: str) -> Tuple[str, dict]:
    afficher_separateur("Décompression B: ARITHMETIQUE + LZW + BWT")
    debut_total = time.time()

    print("\nLecture du fichier compressé (format binaire)...")
    meta = _charger_compact(fichier_compresse)
    print(f"{len(meta['blocs_arith'])} blocs arithmétiques chargés")

    #Etape 1: Codage arithmétique inverse
    print("\nEtape 1/3 : Codage Arithmétique Inverse")
    t1 = time.time()
    codes_lzw = arithmetique_decompress(meta['blocs_arith'], meta['longueurs_blocs'])
    print(f"{len(codes_lzw):,} codes récupérés  —  {time.time() - t1:.2f}s")

    #Etape 2: LZW inverse
    print("\nEtape 2/3 : LZW Inverse")
    t2 = time.time()
    bwt_data = lzw_decompress(codes_lzw)
    print(f"{len(bwt_data):,} bytes récupérés  —  {time.time() - t2:.2f}s")

    #Etape 3: BWT inverse
    print("\nEtape 3/3 : BWT Inverse")
    t3 = time.time()
    bwt_blocks = []
    offset = 0
    for taille in meta['tailles_blocs_bwt']:
        bwt_blocks.append(bwt_data[offset:offset + taille])
        offset += taille
    data_originale = bwt_inverse(bwt_blocks, meta['indices_bwt'])
    print(f"{len(bwt_blocks):,} blocs — {len(data_originale):,} bytes  —  {time.time() - t3:.2f}s")

    print("\nVérification de l'intégrité...")
    integrite_ok = (calculer_hash(data_originale) == meta['hash_original'])
    print("Intégrité verifiée !" if integrite_ok
          else "Erreur d'intgrité !")

    fichier_decompresse = "decompresse_" + meta['nom_original']
    with open(fichier_decompresse, 'wb') as f:
        f.write(data_originale)
    duree = time.time() - debut_total
    print(f"\nFichier décompressé : {fichier_decompresse}")

    return fichier_decompresse, {
        'temps_decompression': duree,
        'integrite'          : integrite_ok,
        'fichier_decompresse': fichier_decompresse
    }


def main():
    fichier_entree = input("Entrez le chemin du fichier à compresser : ").strip()
    if not fichier_entree:
        print("Aucun fichier spécifié.")
        return

    fichier_compresse, stats_comp = compresser(fichier_entree)
    if not fichier_compresse:
        print("\nLa compression a échoué.")
        return

    fichier_decompresse, stats_decomp = decompresser(fichier_compresse)

    afficher_separateur("Résumé")
    print(f"\nFICHIERS :")
    print(f"   Original    : {fichier_entree}")
    print(f"   Compressé   : {fichier_compresse}")
    print(f"   Décompressé : {fichier_decompresse}")

    print(f"\nTAILLES :")
    print(f"   Avant  : {stats_comp['taille_originale']:,} bytes "
          f"({stats_comp['taille_originale'] / 1024 / 1024:.2f} Mo)")
    print(f"   Après  : {stats_comp['taille_compressee']:,} bytes "
          f"({stats_comp['taille_compressee'] / 1024 / 1024:.2f} Mo)")
    print(f"   Taux   : {stats_comp['taux_compression']:.2f}%")

    print(f"\nPERFORMANCES :")
    print(f"   Compression   : {stats_comp['temps_compression']:.2f}s")
    print(f"   Décompression : {stats_decomp['temps_decompression']:.2f}s")
    print(f"   Total         : "
          f"{stats_comp['temps_compression'] + stats_decomp['temps_decompression']:.2f}s")

    print(f"\nINTEGRITE :")
    if stats_decomp['integrite']:
        print("Fichier décompressé identique à l'original !")
    else:
        print("Fichier décompressé différent de l'original !")

    afficher_separateur()
    print("\nTerminé !\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterruption.")
        sys.exit(0)
    except Exception as e:
        print(f"\nErreur : {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)