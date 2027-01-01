# SQ2: Box Office

> Part of the Advent of Cyber 2026 Sidequest writeup series by Spark.Cakes. Flags, credentials and instance identifiers are redacted.

**TryHackMe Advent of Cyber 2026, Side Quest 2 · Cypher Creek · File Forensics · Medium**

| | |
|---|---|
| **Input** | One downloadable MP4 — no live target this time |
| **Final result** | The room code recovered from a puzzle hidden inside the video file |
| **Answer format** | Three letters, a hyphen, five letters (`ABC-DEFGH` shape) |

> The final code, the exact solution moves and the decryption constants are
> redacted in this version. Everything else is written so the solve can be
> repeated from a fresh copy of the task file.

## Contents

- [At a glance](#at-a-glance)
- [Tools used](#tools-used)
- [1. First look at the video](#1-first-look-at-the-video)
- [2. Walking the MP4 boxes](#2-walking-the-mp4-boxes)
- [3. A verse and sixty-four bytes](#3-a-verse-and-sixty-four-bytes)
- [4. Swapping the head of the file](#4-swapping-the-head-of-the-file)
- [5. Reading the program without running it](#5-reading-the-program-without-running-it)
- [6. The board behind the XOR](#6-the-board-behind-the-xor)
- [7. Searching instead of pushing by hand](#7-searching-instead-of-pushing-by-hand)
- [8. Reading the answer off the top row](#8-reading-the-answer-off-the-top-row)
- [Closing thoughts](#closing-thoughts)
- [Defensive takeaways](#defensive-takeaways)

## At a glance

| # | Answer | Where it was hiding | The step that got us there |
|---:|---|---|---|
| 1 | `███-█████` | Letter tiles inside a terminal game | MP4 `free` box → replacement ELF header → static analysis → crate-puzzle search |

The chain in one line:

> ordinary MP4 → oversized `free` box after the media data → a verse plus
> 64 hex-encoded bytes → those bytes become a new file header → the video
> turns out to be a program in disguise → XOR layers come off the board and
> the text → a push-based search solves the crate puzzle → the top row of
> tiles spells the code.

## Tools used

- `ffprobe` and `strings` for the first pass
- Python 3 for box walking, header surgery and the solver
- `readelf` and `objdump` for the static analysis

## 1. First look at the video

Side Quest 2 changes the rules: there is no machine to attack, just a video
file from the task download and a taunting rhyme from the Bandit Yeti about
something concealed deep inside the message. The expected answer is a short
code, not a `THM{...}` flag.

The cheap checks come first. What streams does the container claim to hold,
and does anything in the raw bytes already match the answer's shape?

```bash
ffprobe -hide_banner challenge.mp4
strings -n 6 challenge.mp4 | grep -E '[A-Z]{3}-[A-Z]{5}'
```

Nothing jumps out. The file presents as a normal clip — a 1080p H.264 video
track with an AAC audio track, no subtitle or data streams — and the pattern
search comes back empty. Spectrograms and frame stepping are the usual next
moves for video steganography, but the rhyme points inward, at the file
itself rather than at anything it displays. That makes the container
structure the interesting surface.

## 2. Walking the MP4 boxes

An MP4 is a row of boxes. Every box opens with a four-byte big-endian size
followed by a four-byte type tag, and players happily skip box types they do
not care about. That tolerance is exactly what makes the format a comfortable
smuggling compartment.

A short script walks the top level and prints each box it steps over:

```python
import struct

blob = open("challenge.mp4", "rb").read()
pos = 0
while pos < len(blob):
    size, kind = struct.unpack(">I4s", blob[pos:pos + 8])
    print(kind.decode("latin1"), "offset", pos, "size", size)
    pos += size
```

The listing starts out boring — `ftyp`, `moov`, a small `free` box, then the
big `mdat` holding the actual media. The surprise sits after `mdat`: a second
`free` box, roughly seven and a half kilobytes, parked at the very end of the
file. The first `free` box is ordinary encoder padding. A second one trailing
the media data is not something encoders produce, and because players ignore
it, the clip still plays perfectly. That is the hiding place.

## 3. A verse and sixty-four bytes

Dumping the contents of that trailing box gives two things: another short
verse, and a long run of hexadecimal underneath it.

The verse is written as a riddle, but its instructions are concrete once you
read it as a recipe: cut the head off the film, overwrite sixty-four symbols,
and the elf underneath wakes up. The hex backs that reading up. It begins
with `7f 45 4c 46` — the `\x7fELF` magic that starts every Linux executable —
and it runs to exactly 128 hex characters. That is 64 bytes, precisely the
size of an ELF64 header.

So the box is carrying a replacement head for the file. Swap the first 64
bytes of the video for these, and whatever is buried in the rest of the file
should become runnable.

## 4. Swapping the head of the file

The surgery is four lines:

```python
header = bytes.fromhex("<128 hex characters copied from the free box>")

data = bytearray(open("challenge.mp4", "rb").read())
data[:64] = header
open("yeti.elf", "wb").write(data)
```

`readelf -h -l yeti.elf` explains how the trick works:

- The result is a statically linked x86-64 executable with no section
  headers.
- One `LOAD` segment maps the entire file into memory.
- Both the entry point and the program headers live inside that appended
  `free` box. The megabytes of video in front of them are dead weight the
  loader maps and never touches.

In other words the file is a polyglot. With its original head it is a video;
with the swapped head it is a program. Sixty-four bytes decide which identity
the operating system sees, and everything after them serves both masters.

## 5. Reading the program without running it

An unknown binary gets audited before it gets executed. There are no symbols,
so the practical route is to carve out the bytes from the entry point onward
and disassemble them as raw x86-64:

```bash
dd if=yeti.elf of=tail.bin bs=1 skip=$((<entry file offset>))
objdump -D -b binary -m i386:x86-64 --adjust-vma=<entry point> tail.bin > dis.txt
grep -c syscall dis.txt
```

The inventory is reassuring. There is no C library at all — the program talks
to the kernel directly — and the few syscall sites only ever ask for:

- `ioctl` with `TCGETS`/`TCSETS`, to switch the terminal into raw mode so it
  can read single keypresses;
- `read` from stdin and `write` to stdout;
- `nanosleep` and `exit`.

No file access, no sockets, no process creation. It is a self-contained
terminal program, and the output routines building ANSI true-colour escape
sequences (`ESC[38;2;R;G;Bm`) say the rest: this thing draws a game.

## 6. The board behind the XOR

Two layers of light obfuscation stand between the disassembly and the game.

**The map.** One small routine answers the question "what is on cell
`(x, y)`?" It fetches a byte from a 76×28 table and XORs it with a key
derived from the coordinates — a small linear formula in `x` and `y`, masked
down to a single byte. The constants sit in the routine itself, so once they
are read off, the whole board decrypts in a loop:

```python
def cell(table, x, y):
    key = (A * x + B * y + C) & 0xFF   # A, B, C lifted from the routine
    return chr(table[y * 76 + x] ^ key)
```

What comes out is a small walled room. `@` marks the player, `#` the walls,
the lowercase letters `a` to `d` are crates, and along the top of the room
runs a row of uppercase letter tiles — three tiles, a wall, then five more
tiles. Keep that layout in mind; it matters at the end.

**The text.** The remaining strings use a rolling XOR instead: the key starts
at a fixed value and steps by a fixed amount for every byte, with a `0x01`
byte flagging the next letter for highlighting. Decrypted, the strings lay
out the whole game — a RANSOMMIT banner, `wasd` movement with undo, reset and
quit keys, and the rules: push crates A, B, C and D onto the letter tiles,
with their final positions ascending from left to right. There is also an
example of what an answer looks like, and a parting taunt about the next
challenge.

The movement code confirms ordinary Sokoban rules. Walls stop you, only one
crate moves at a time, and a crate cannot be shoved into a wall or into
another crate.

## 7. Searching instead of pushing by hand

Playing it manually is possible, but the room is small enough to search
exhaustively — and a search also proves whether the solution is unique. Two
choices keep the state space sane:

- **Branch on pushes, not on steps.** A state is the set of crate positions
  plus the region the player can reach on foot. Normalising the player
  position to the smallest reachable cell collapses states that only differ
  by where the player happens to be standing.
- **Prune dead squares.** A reverse search, pulling crates away from every
  letter tile, marks the floor cells from which a tile is still reachable.
  Any push landing a crate outside that live region is discarded unread.

```text
for each state (crate positions, reachable player region):
    if all crates rest on tiles and x(A) < x(B) < x(C) < x(D):
        record the solution
    for each crate, for each direction:
        if the player can stand on the push-from cell
           and the destination is free, live floor:
            push, and keep the state if it is new
```

The search works through on the order of two hundred thousand push-states
and lands on exactly one arrangement that satisfies the rules. Replaying the
recovered keystrokes through an independent simulator confirms every move is
legal under the game's own rules, so the board is genuinely solvable and the
answer genuinely unique.

## 8. Reading the answer off the top row

The last step is where this room earns its keep, because the obvious reading
is the wrong one. It is tempting to treat the example string in the game as
pairs — crate A on this tile, crate B on that one. Looking at the example's
raw bytes instead shows the spacing doing the talking: the wider gap sits
exactly where the wall is. The example is not a list of pairs; it is a
picture of the tile row, with each crate covering the letter of the tile it
stands on.

A made-up illustration of the reading (not the room's letters):

```text
tiles:    P Q R | S T U V W     (three tiles, a wall, five tiles)
board:    P a R | S b c V d     (crates resting on some of the tiles)
read as:  P A R - S B C V D
```

Three tiles, a wall, five tiles is precisely the `ABC-DEFGH` shape — the wall
is the hyphen. So the solved board reads left to right along the top row:
where a crate sits, write the crate's letter; everywhere else, write the
tile's own letter; the wall becomes the dash. That produces the code, and
the room is done.

> **Gotcha worth remembering:** both readings of the example produce an
> eight-letter string, so the answer format alone cannot tell you which is
> right. The geometry — three tiles, wall, five tiles — settles it. When a
> challenge hands you an example, inspect its exact bytes and spacing, not
> just its characters.

## Closing thoughts

Box Office is a neat change of pace after the first quest: no target, no
shell, just a file that is two things at once. The whole solve is a chain of
small recognitions — a box that should not be there, a magic number in a hex
dump, a header size that matches a riddle, a syscall list short enough to
trust, and a tile row whose shape is the answer format. None of the steps is
hard on its own; the craft is in noticing that each one hands you the next.

## Defensive takeaways

- **Container formats tolerate junk.** Players skip boxes they do not need,
  so payloads appended in a `free` box survive playback untouched. Walk the
  box tree; never stop at the stream list.
- **Validate structure, not extensions.** A 64-byte header swap turned a
  video into a working program. Anything that trusts a filename or a magic
  number alone will be fooled by polyglots.
- **Recognise magic bytes on sight.** `7f454c46` for ELF, `504b0304` for
  ZIP, `89504e47` for PNG — a hex dump tells you what a file wants to be.
- **Audit before executing.** A syscall inventory is a fast way to judge an
  unknown binary, and here static analysis alone was enough to reach the
  answer.
- **Light XOR is decoration.** Every key in this binary was a constant or a
  coordinate formula stored next to the data it protected. Obfuscation slows
  down a casual reader and nobody else.
