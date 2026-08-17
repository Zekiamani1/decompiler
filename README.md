# sister decompiler

Decompiler x86-64 ELF → C++ dengan tampilan GUI. Program ini menerima sebuah
binary hasil kompilasi program C/C++, membongkarnya, lalu menampilkan kembali
rekonstruksi kodenya per fungsi, dengan daftar fungsi di kiri dan kode hasil
rekonstruksi di kanan lengkap dengan alamat tiap baris di binary.


Ditulis dalam Python dengan `pyelftools` untuk membaca ELF, `capstone` untuk
mendekode instruksi, dan `tkinter` untuk GUI-nya.

| Berkas | Isi |
|---|---|
| `main.py` | titik masuk, berisi seluruh alur decompiler lalu membuka GUI |
| `loader.py` | membaca ELF dan mendisassemble tiap fungsi |
| `cfg.py` | memotong instruksi jadi basic block dan menganalisa control flow graph |
| `lift.py` | menerjemahkan instruksi jadi statement C |
| `structure.py` | mengembalikan `if` / `while` / `do-while` dari lompatan |
| `emit.py` | mencetak teks C++-nya |
| `common.py` | record `Function` + tabel register dan helper teks |
| `gui.py` | jendela aplikasi |
| `test_decompile.py`, `test_gui.py` | pengujian |
| `PLAN.md` | catatan desain yang lebih teknis, tahap per tahap |

---

## 1. How it works

Proses dimulai dari **file ELF**. Semua segmen yang akan dimuat ke
memori disalin apa adanya, sehingga alamat mana pun bisa dibaca persis seperti
yang dilihat program saat berjalan, ini nanti dipakai untuk mengambil string
literal, konstanta pecahan, isi variabel global, dan tabel lompatan. Dari tabel
simbol diambil daftar fungsi beserta alamat dan ukurannya. Kerangka bawaan
compiler seperti `_start` dan `frame_dummy` dibuang karena tidak bermakna banyak. Dari tabel relokasi dan stub PLT dibangun mapping alamat terhadap
nama fungsi libc, supaya sebuah `call` ke alamat 0x1050 nanti tercetak sebagai
`printf(...)` dan bukan `sub_1050(...)`. Setelah itu byte tiap fungsi
didisassemble sekali jalan menjadi daftar instruksi. Semua ini menempel pada
satu objek `Function` per fungsi, yang terus bertambah isinya sepanjang proses.

Dari deretan instruksi itu dibentuk **control flow graph (CFG)**. Instruksi dipotong
menjadi basic block, potongan lurus yang hanya bisa dimasuki dari awal dan
keluar di akhir, lalu tiap blok diperiksa ujungnya, yaitu return, jump, conditional jump, atau register jump. Di titik ini blok-blok tadi berubah
dari list of instruction menjadi graf. Melalui proses ini, hal hal seperti posisi stack
pointer di tiap blok,
berapa argumen yang diterima sebuah fungsi, register mana yang membawa nilai baliknya , dan apakah sebuah `jmp rax` sebenarnya adalah `switch` dapat diketahui.

Setelah itu, barulah prose penerjemahan menjadi kode C dilakukan, atau bisa disebut "lifting". Hal ini dapat dilakukan dengan cara setiap register mesin dianggap sebagai satu variabel C bertipe `long`, jadi `rax` benar-benar menjadi variabel bernama `rax`, dan
akses memori ditulis lewat pointer yang di-cast. Dengan aturan itu `add rax,
rbx` menjadi `rax = rax + rbx;`. Untuk menjamin hasil tetap akurat, digunakan beberapa aturan seperti berikut: 
- Akses register
kecil seperti `eax` atau `al` harus ditulis sebagai cast dengan aturan
penulisan yang tepat
- Alamat seperti `[rsp+12]` diubah menjadi variabel lokal
bernama
-  flag prosesor tidak disimulasikan bit demi bit melainkan diingat "apa yang tadi dibandingkan" lalu dipakai saat `jcc` berikutnya muncul
- konstanta yang menunjuk ke `.rodata` diambil isinya supaya string kembali
muncul sebagai `"literal"`.

Hasil tahap sebelumnya masih berupa kumpulan blok yang saling melompat, yang secara
teknis benar tapi terbaca seperti kode assembly berbahasa C. Karena itu sekarang struktur flow control perlu dibentuk ulang. Blok yang dilompati mundur dianggpa sebagai loop, blok yang dilompati maju dianggap sebagai `if` (dan `else` bila
polanya cocok), lalu dirapikan menjadi `while (c) { … }` atau
`do { … } while (c);` bila bentuknya memang begitu. Kalau ada pola yang tidak
masuk akal untuk dipaksakan, program tidak menebak dan jatuh kembali ke
`goto`.

Terakhir semuanya "dicetak menjadi teks C++", mulai dari deklarasi fungsi libc
yang dipakai, variabel global beserta isinya yang dibaca langsung dari binary,
prototipe, lalu tiap fungsi dengan deklarasi variabelnya di atas. 

---

## 2. Strategi implementasi

- **Python** dipilih karena mempermudah proses development dan karena adanya
  berbagai package yang membantu seperti `capstone` dan `pyelftools`. Selain
  itu, program ini tidak membutuhkan processing yang lama. GUI-nya memakai
  `tkinter` karena sudah bawaan Python, jadi tidak menambah dependensi.

- **Satu register jadi satu variabel `long` dan satu instruksi jadi satu
  statement.** Ini dilakukan untuk mempermudah proses lifting

- **Flag prosesor tidak disimulasikan.** Yang disimpan cuma "tadi
  membandingkan A dengan B", lalu `jle` berikutnya langsung jadi
  `if (A <= B)`. Meniru flag bit demi bit hanya bikin hasilnya tak terbaca.

- **Frame stack diamankan dulu sebelum dirapikan.** Kalau alamat variabel
  lokal tidak pernah diambil, tiap slot jadi variabel biasa seperti
  `int v_12;`. Begitu ada `lea` yang mengambil alamat lokal, seluruh frame jadi
  satu array byte, karena pointer bisa berjalan ke variabel tetangganya
  sedangkan compiler bebas menata urutan variabel lokal.

- **Argumen dan nilai balik mengikuti ABI, bukan tipe aslinya.** Jumlah argumen
  ditebak dari register yang dibaca sebelum ditulis, `printf` dan sejenisnya
  dibaca dari format string-nya, dan nilai balik ditentukan dari register yang
  dibaca pemanggil sesudah `call`.

---

## 3. Run
### Prasyarat


-  Python 3.8+
-  pyelftools
-  capstone
-  tkinter 

```bash
pip install pyelftools capstone
```

### Menjalankan

```bash
python3 main.py
```
---

## 4. Pengujian dan hasilnya
### 4.1

Source code:

```c
#include <stdio.h>
int sum(int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }
int main(int argc, char **argv) {
    int a[10];
    for (int i = 0; i < 10; i++) a[i] = i * argc + 3;
    int total = sum(a, 10);
    int m = a[0];
    for (int i = 1; i < 10; i++) if (a[i] > m) m = a[i];
    printf("total=%d max=%d a[4]=%d\n", total, m, a[4]);
    return 0;
}
```

Hasil:

![](images/branch1.png)

![](images/branch3.png)

### 4.2

Source code:

```c
#include <stdio.h>
int main(int argc, char **argv) {
    int sum = 0, limit = argc + 9;
    for (int i = 1; i <= limit; i++) sum += i * i;
    int n = argc + 4, f = 1;
    while (n > 1) { f *= n; n--; }
    int k = 0, c = 0;
    do { c += k * 3; k++; } while (k < limit);
    printf("sum=%d fact=%d c=%d\n", sum, f, c);
    return 0;
}
```

Hasil:

![](images/loop1.png)

![](images/loop2.png)

### 4.3

Source code:

```c
#include <stdio.h>
int op(int kind, int a, int b) {
    switch (kind) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return b ? a / b : -1;
    case 4: return a % (b + 1);
    case 5: return a << (b & 7);
    case 6: return a | b;
    default: return 0;
    }
}
int main(int argc, char **argv) {
    for (int i = 0; i < 8; i++) printf("%d:%d ", i, op(i, 100 * argc, 7));
    printf("\n");
    return 0;
}
```

Hasil:

![](images/switch1.png)

![](images/switch2.png)

![](images/switch3.png)
