# Compiled test samples

Small programs written for these tests, kept in compiled form so that the tests need no
compiler. Nothing here is executed. To rebuild:

```bash
javac App.java
docker run --rm -v "$PWD:/w" -w /w gcc:13 sh -c '
  gcc -O2 -w openssl_calls.c -o openssl_calls.elf -lcrypto && strip openssl_calls.elf
  gcc -O2 own_ciphers.c -o own_ciphers.elf && gcc clean.c -o clean.elf'
```
