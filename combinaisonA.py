import os
import sys
import time
import pickle
import hashlib
from collections import Counter
from multiprocessing import Pool, cpu_count
from typing import Tuple, Dict, List

def calculer_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def afficher_separateur(titre: str = ""):
    # Affichage separateur
    if titre:
        print(f"{titre}")
    else:
        print("-"*70)

# Compression utilise le double-chaine
def bwt_transform_block(data: bytes) -> Tuple[bytes, int]:
    s = data + b'\x00' 
    n = len(s)
    doubled = s + s      

    indices = sorted(range(n), key=lambda i: doubled[i:i + n])

    index_original = indices.index(0)

    bwt = bytes(s[(i - 1) % n] for i in indices)

    return bwt, index_original


def bwt_transform(data: bytes) -> Tuple[List[bytes], List[int]]:
    BLOCK_SIZE = 4 * 1024  # 4 Ko par bloc

    blocs = [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
    nb_blocs = len(blocs)
    nb_coeurs = cpu_count()

    print(f"{nb_blocs} blocs de 4 Ko, {nb_coeurs} cœurs utilisés")

    with Pool(processes=nb_coeurs) as pool:
        resultats = pool.map(bwt_transform_block, blocs)

    bwt_blocks = [r[0] for r in resultats]
    indices    = [r[1] for r in resultats]

    return bwt_blocks, indices


def bwt_inverse_block(args: Tuple[bytes, int]) -> bytes:
    bwt_data, index_original = args
    n = len(bwt_data)

    # Compter les occurrences de chaque byte
    compte = [0] * 256
    for b in bwt_data:
        compte[b] += 1

    # Calculer les positions de départ dans la colonne triée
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

    return bytes(resultat).rstrip(b'\x00')


def bwt_inverse(bwt_blocks: List[bytes], indices: List[int]) -> bytes:
    args = list(zip(bwt_blocks, indices))

    with Pool(processes=cpu_count()) as pool:
        blocs_restaures = pool.map(bwt_inverse_block, args)

    return b''.join(blocs_restaures)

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
    code_precedent = codes[0]
    sequence_precedente = dictionnaire[code_precedent]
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

class NoeudHuffman:
    def __init__(self, valeur, frequence):
        self.valeur    = valeur
        self.frequence = frequence
        self.gauche    = None
        self.droit     = None

    def __lt__(self, autre):
        return self.frequence < autre.frequence


def huffman_compress(codes_lzw: List[int]) -> Tuple[bytes, Dict, int]:
    import heapq

    frequences = Counter(codes_lzw)

    tas = [NoeudHuffman(code, freq) for code, freq in frequences.items()]
    heapq.heapify(tas)

    if len(tas) == 1:
        seul = heapq.heappop(tas)
        codes_huffman = {seul.valeur: '0'}
    else:
        while len(tas) > 1:
            gauche = heapq.heappop(tas)
            droit  = heapq.heappop(tas)
            parent = NoeudHuffman(None, gauche.frequence + droit.frequence)
            parent.gauche = gauche
            parent.droit  = droit
            heapq.heappush(tas, parent)

        codes_huffman = {}

        def parcourir(noeud, code):
            if noeud.valeur is not None:
                codes_huffman[noeud.valeur] = code if code else '0'
                return
            if noeud.gauche:
                parcourir(noeud.gauche, code + '0')
            if noeud.droit:
                parcourir(noeud.droit, code + '1')

        parcourir(tas[0], '')

    bits = ''.join(codes_huffman[code] for code in codes_lzw)
    padding = (8 - len(bits) % 8) % 8
    bits_padded = bits + '0' * padding
    donnees = int(bits_padded, 2).to_bytes(len(bits_padded) // 8, byteorder='big')

    return donnees, codes_huffman, padding


def huffman_decompress(donnees: bytes, table: Dict, padding: int, longueur: int) -> List[int]:
    table_inverse = {code: valeur for valeur, code in table.items()}

    bits = bin(int.from_bytes(donnees, byteorder='big'))[2:].zfill(len(donnees) * 8)
    if padding > 0:
        bits = bits[:-padding]

    codes = []
    code_actuel = ''
    for bit in bits:
        code_actuel += bit
        if code_actuel in table_inverse:
            codes.append(table_inverse[code_actuel])
            code_actuel = ''
            if len(codes) == longueur:
                break

    return codes


def compresser(fichier_entree: str) -> Tuple[str, dict]:   
    afficher_separateur("Compression A: BWT + LZW + HUFFMAN")

    if not os.path.exists(fichier_entree):
        print(f"Le fichier '{fichier_entree}' n'existe pas.")
        return None, None

    taille_mo = os.path.getsize(fichier_entree) / (1024 * 1024)
    if taille_mo <= 100:
        print(f"Erreur : Taille minimale non atteinte !")
        print(f"Taille actuelle : {taille_mo:.2f} Mo")
        print(f"Minimum requis  : > 100 Mo")
        return None, None

    print(f"Fichier : {fichier_entree}")
    print(f"Taille  : {taille_mo:.2f} Mo (> 100 Mo)")

    debut_total = time.time()

    # Lecture
    print("\nLecture du fichier...")
    with open(fichier_entree, 'rb') as f:
        data_originale = f.read()
    taille_originale = len(data_originale)
    hash_original    = calculer_hash(data_originale)
    print(f"   {taille_originale:,} bytes lus")

    # Etape 1 : BWT
    print("\n Etape 1/3 : BWT (Burrows-Wheeler Transform)")
    t1 = time.time()
    bwt_blocks, indices_bwt = bwt_transform(data_originale)
    print(f"    {len(bwt_blocks)} blocs traités")
    print(f"    Terminé en {time.time() - t1:.2f}s")

    bwt_data = b''.join(bwt_blocks)

    # Etape 2 : LZW
    print("\n Etape 2/3 : LZW (Lempel-Ziv-Welch)")
    t2 = time.time()
    codes_lzw = lzw_compress(bwt_data)
    print(f"    {len(bwt_data):,} bytes → {len(codes_lzw):,} codes")
    print(f"    Terminé en {time.time() - t2:.2f}s")

    # Etape 3 : Huffman
    print("\n Etape 3/3 : Huffman")
    t3 = time.time()
    donnees_huffman, table_huffman, padding = huffman_compress(codes_lzw)
    print(f"    {len(codes_lzw):,} codes → {len(donnees_huffman):,} bytes")
    print(f"    Terminé en {time.time() - t3:.2f}s")

    # Sauvegarde
    fichier_compresse = fichier_entree + ".compressed"
    metadonnees = {
        'indices_bwt'        : indices_bwt,
        'tailles_blocs_bwt'  : [len(b) for b in bwt_blocks],
        'table_huffman'      : table_huffman,
        'padding'            : padding,
        'longueur_codes_lzw' : len(codes_lzw),
        'hash_original'      : hash_original,
        'nom_original'       : os.path.basename(fichier_entree)
    }

    with open(fichier_compresse, 'wb') as f:
        pickle.dump(metadonnees, f)
        f.write(donnees_huffman)

    taille_compressee = os.path.getsize(fichier_compresse)
    taux  = (1 - taille_compressee / taille_originale) * 100
    duree = time.time() - debut_total

    stats = {
        'taille_originale' : taille_originale,
        'taille_compressee': taille_compressee,
        'taux_compression' : taux,
        'temps_compression': duree,
        'fichier_compresse': fichier_compresse
    }

    print(f"\n Fichier compressé sauvegardé : {fichier_compresse}")
    return fichier_compresse, stats


def decompresser(fichier_compresse: str) -> Tuple[str, dict]:    
    afficher_separateur(" Décompression A : HUFFMAN + LZW + BWT")

    debut_total = time.time()

    print("\n Lecture du fichier compressé...")
    with open(fichier_compresse, 'rb') as f:
        metadonnees     = pickle.load(f)
        donnees_huffman = f.read()
    print(f"    Métadonnées récupérées")

    # Etape 1 : Huffman inverse
    print("\n Etape 1/3 : Huffman Inverse")
    t1 = time.time()
    codes_lzw = huffman_decompress(
        donnees_huffman,
        metadonnees['table_huffman'],
        metadonnees['padding'],
        metadonnees['longueur_codes_lzw']
    )
    print(f"    {len(codes_lzw):,} codes récupérés")
    print(f"    Terminé en {time.time() - t1:.2f}s")

    # Etape 2 : LZW inverse
    print("\n Etape 2/3 : LZW Inverse")
    t2 = time.time()
    bwt_data = lzw_decompress(codes_lzw)
    print(f"    {len(bwt_data):,} bytes récupérés")
    print(f"    Terminé en {time.time() - t2:.2f}s")

    # Etape 3 : BWT inverse
    print("\n Etape 3/3 : BWT Inverse")
    t3 = time.time()

    bwt_blocks = []
    offset = 0
    for taille in metadonnees['tailles_blocs_bwt']:
        bwt_blocks.append(bwt_data[offset:offset + taille])
        offset += taille

    data_originale = bwt_inverse(bwt_blocks, metadonnees['indices_bwt'])
    print(f"    {len(bwt_blocks):,} blocs reconstruits")
    print(f"    {len(data_originale):,} bytes récupérés")
    print(f"    Terminé en {time.time() - t3:.2f}s")

    # Vérification d'intégrité
    print("\n Vérification de l'intégrité...")
    hash_decompresse = calculer_hash(data_originale)
    integrite_ok     = (hash_decompresse == metadonnees['hash_original'])

    if integrite_ok:
        print("   Fichiers identiques (bit à bit) !")
    else:
        print("Les fichiers ne correspondent pas !")

    fichier_decompresse = "decompresse-" + metadonnees['nom_original']
    with open(fichier_decompresse, 'wb') as f:
        f.write(data_originale)

    duree = time.time() - debut_total

    stats = {
        'temps_decompression': duree,
        'integrite'          : integrite_ok,
        'fichier_decompresse': fichier_decompresse
    }

    print(f"\n Fichier décompressé sauvegardé : {fichier_decompresse}")
    return fichier_decompresse, stats



def main():
    fichier_entree = input("Entrez le chemin du fichier à compresser : ").strip()

    if not fichier_entree:
        print(" Aucun fichier spécifié.")
        return

    # Compression
    fichier_compresse, stats_comp = compresser(fichier_entree)

    if not fichier_compresse:
        print("\n La compression a échoué.")
        return

    # Decompression
    fichier_decompresse, stats_decomp = decompresser(fichier_compresse)


    print(f"\n FICHIERS :")
    print(f"   Original      : {fichier_entree}")
    print(f"   Compressé     : {fichier_compresse}")
    print(f"   Décompressé   : {fichier_decompresse}")

    print(f"\n TAILLES :")
    print(f"   Avant compression    : {stats_comp['taille_originale']:,} bytes "
          f"({stats_comp['taille_originale']/1024/1024:.2f} Mo)")
    print(f"   Après compression    : {stats_comp['taille_compressee']:,} bytes "
          f"({stats_comp['taille_compressee']/1024/1024:.2f} Mo)")
    print(f"   Taux de compression  : {stats_comp['taux_compression']:.2f}%")

    print(f"\n  PERFORMANCES :")
    print(f"   Temps compression    : {stats_comp['temps_compression']:.2f}s")
    print(f"   Temps décompression  : {stats_decomp['temps_decompression']:.2f}s")
    print(f"   Temps total          : "
          f"{stats_comp['temps_compression'] + stats_decomp['temps_decompression']:.2f}s")

    print(f"\n INTEGRITE :")
    if stats_decomp['integrite']:
        print("Le fichier décompressé est identique à l'original !")
    else:
        print("Le fichier décompressé est différent de l'original !")



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n Interruption par l'utilisateur.")
        sys.exit(0)
    except Exception as e:
        print(f"\n Erreur : {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)