# Stagefright демо — CVE-2015-1538 бүхэл тооны overflow → heap overflow

ICSI251 нэмэлт онооны даалгавар. Багийн демо (заавал, 2 хүн).
С.Тэмүүлэн (22B1NUM6637) · Э.Хангарьд (22B1NUM4730)

Интерактив хуудас: https://apoca72.github.io/stagefright-demo/ · симуляц: `stagefright-sim.html`

## Юу харуулж байна вэ

`libStagefright` дэх `SampleTable::setTimeToSampleParams` MP4-ийн `stts` атомаас
entry-ийн тоог (`count`) уншаад `count * 2 * sizeof(uint32_t)` (= `count * 8`) байт
буфер хуваарилдаг байв (AOSP android-5.1.0_r1, `SampleTable.cpp` мөр 337 `new[]`, мөр 346 `ntohl` loop). 32 бит `size_t` дээр энэ үржвэр wrap хийснээр буфер хэт бага
хуваарилагдаж, дараа нь `count` удаа бичихэд **heap buffer overflow** үүснэ.

`demo.c` нь энэ механизмыг хамгийн бага хэлбэрээр давтана:

| Алхам | Утга |
|---|---|
| `count` (файлаас) | `0x40000001` (1 073 741 825) |
| `entry` хэмжээ | 8 байт |
| Хэрэгтэй (64 бит) | `0x2_00000008` ≈ 8.6 ГБ (8 GiB) |
| `bytes` (32 бит) | `0x00000008` = **8 байт** ← wrap |
| `malloc(bytes)` | 8 байт хуваарилна |
| Бичих давталт | `count` удаа → хил давна |

64 бит host дээр 32 бит truncation-ийг давтахын тулд арифметикийг `uint32_t`-ээр
тодорхой хийсэн (жинхэнэ код 32 бит Android дээр `size_t` ашигласан).

Хялбаршуулалт: демо бичилтийг `0x41`-ээр хийдэг. Жинхэнэ stts loop нь буфер дээр
байрандаа `ntohl` хийдэг тул утгыг халдагч сонгодоггүй — энэ зам зөвхөн crash.
Халдагчийн байтаар объект дарах нь stsc (Android 4.0.4) ба tx3g (CVE-2015-3864) алдаанд.
8 байтын буфер Android 4.x дээр гарна; 5.0+ дээр compiler-ийн `new[]` шалгалт үүнийг
барьж процесс зогсоно (DoS).

## Ажиллуулах

valgrind суусан ямар ч Linux x86-64 (WSL Ubuntu ч болно). Курсын сервер дээр
(Debian 13, gcc 14.2.0, valgrind 3.24) шалгасан:

```
git clone https://github.com/Apoca72/stagefright-demo && cd stagefright-demo
bash run.sh
# эсвэл серверт: scp demo.c run.sh <user>@<server>:~/sf/ && ssh <user>@<server> "cd ~/sf && bash run.sh"
```

valgrind-гүйгээр `./demo` ажиллуулбал heap-ийг эвдэж `Segmentation fault`-аар унана
(exit 139) — санаатай undefined behaviour (хил давсан бичилт).

AddressSanitizer энэ сервер дээр ажиллахгүй: `ulimit -v` нь 4 ГБ-аар хатуу
хязгаарлагдсан тул ASan-ийн shadow memory (~16 ТБ) reserve хийж чадахгүй. Иймд
илрүүлэгчээр **valgrind memcheck**-ийг ашигласан. `--exit-on-first-error=yes`
нь wrap-ийн дараах 10^9 давталтыг гүйцэхээс сэргийлж, эхний буруу бичилт дээр
зогсооно.

## Хүлээгдэж буй үр дүн

`demo-output.txt`-д хадгалсан. Гол мөр:

```
needed (64-bit)  = 0x200000008 byte (8589934600)
bytes  (32-bit)  = 0x00000008 byte (8)  <-- wrap!
...
entry 0-г offset 0-д бичлээ
==...== Invalid write of size 8
==...==    by 0x... main (demo.c:63)
==...==  Address 0x... is 0 bytes after a block of size 8 alloc'd
==...==    by 0x... main (demo.c:51)
```

Арифметикийн алдаа (Лекц 02–03: unsigned overflow, truncation) шууд санах ойн
алдаа (CS:APP 3-р бүлэг: heap buffer overflow) болж хувирсныг нэг трэйсэд
харуулж байна.

## Файлууд

- `demo.c` — демо эх код
- `run.sh` — build + valgrind ажиллуулах скрипт
- `demo-output.txt` — серверээс авсан гүйлтийн бодит гаралт
- `demo-overflow.mp4` — терминал гүйлтийн бичлэг, Windows Terminal загвар (зогсоох боломжтой video)
- `demo-overflow.gif` — мөн GIF хувилбар
- `overflow-chain.mp4` — халдлагын гинжин хэлхээний ерөнхий animation (MMS → RCE). Анхаар: stts зам өөрөө зөвхөн crash хийдэг; нийтлэгдсэн RCE нь stsc (Android 4.0.4) ба tx3g (CVE-2015-3864) алдаагаар хийгдсэн
- `index.html` — интерактив тайлбар хуудас (GitHub Pages)
- `stagefright-sim.html` — stts алхам алхмаар симуляц (4.x / 5.x, stts vs tx3g)
- `stagefright-poster.png` — нэг хуудасны failure-chain poster
- `slides/` — илтгэлийн click-step слайд (14 слайд, 37 алхам) ба PDF нөөц; ажиллуулах заавар `slides/README.md`-д
- `docs/csp-incident-stagefright.docx` — тайлан (8 хуудас, 8 асуулт дарааллаар)
- `docs/csp-incident-stagefright-summary.docx` — нэг хуудасны хураангуй (docx)
- Интерактив симуляц онлайнаар: https://apoca72.github.io/stagefright-demo/stagefright-sim.html
