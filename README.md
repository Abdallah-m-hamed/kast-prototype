# KAST throwaway prototype

**Not secure. AI-written. Not part of KAST.** A shared `net/` folder stands in for XMPP.

## Build (Linux, or WSL on Windows)
    sudo apt install g++      # Ubuntu/Debian, if not installed
    g++ -std=c++17 kast_cli.cpp -o kast

## Run
Open one terminal per user, all inside this folder, and run `./kast`.
Use for example admin@x.org, g1@x.org, g2@x.org, g3@x.org, ali@y.org.

1. admin: menu 2, create a vote (3 guardians, 2 needed, voter ali@y.org, 30 minutes).
2. g1, g2, g3: menu 4, accept with `1` (Yes). Press Enter in each until all show "key ready" (check in menu 4).
3. admin: press Enter to publish the key.
4. ali: menu 1, choose, then `1` (Cast).
5. admin: menu 3, close voting with `1` (Yes).
6. g1, g2: menu 4, answer `1` (Yes) to decrypt.
7. admin, then g1 and g2: press Enter in turn until menu 3 shows the results.

## Reset
    rm -rf net private

## Other demo (crypto only)
    g++ -std=c++17 demo.cpp -o demo && ./demo

## Real XMPP version (kast_xmpp.cpp)
Test data only: messages are NOT encrypted end to end and the crypto is a toy.

Ubuntu/Debian:

    sudo apt install g++ cmake qtbase5-dev libqxmpp-dev
    cmake -S . -B build && cmake --build build
    ./build/kast_xmpp

- Each tester needs an XMPP account; list guardians and voters by full JID.
- Close Kaidan/Dino for that account, or use a spare account.
- If messages do not arrive, add each other as contacts first.
- Press Enter in the menu to process new messages.
- Reset: rm -rf build net private outbox

The steps of an election are the same as above.
