# qorechain-pqc C binding (over liboqs).
#
# Requires liboqs (>= 0.10, FIPS-204/203) and its crypto backend (OpenSSL).
#   macOS:  brew install liboqs openssl@3
#   Linux:  build/install liboqs; apt install libssl-dev
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=c11
OQS_CFLAGS := $(shell pkg-config --cflags liboqs 2>/dev/null)
OQS_LIBS := $(shell pkg-config --libs liboqs 2>/dev/null || echo -loqs)
CRYPTO_CFLAGS := $(shell pkg-config --cflags libcrypto 2>/dev/null)
CRYPTO_LIBS := $(shell pkg-config --libs libcrypto 2>/dev/null || echo -lcrypto)
# Homebrew's liboqs dylib carries an @rpath install name, so embed the libdir
# as an rpath or the test binary aborts at load on macOS.
OQS_LIBDIR := $(shell pkg-config --variable=libdir liboqs 2>/dev/null)
comma := ,

ALL_CFLAGS := $(CFLAGS) $(OQS_CFLAGS) $(CRYPTO_CFLAGS)
ALL_LIBS := $(OQS_LIBS) $(CRYPTO_LIBS) $(if $(OQS_LIBDIR),-Wl$(comma)-rpath$(comma)$(OQS_LIBDIR))

.PHONY: all test clean lib
all: test

libqorechain_pqc.a: qorechain_pqc.c qorechain_pqc.h
	$(CC) $(ALL_CFLAGS) -c qorechain_pqc.c -o qorechain_pqc.o
	ar rcs $@ qorechain_pqc.o

lib: libqorechain_pqc.a

test_vectors: test_vectors.c libqorechain_pqc.a
	$(CC) $(ALL_CFLAGS) test_vectors.c libqorechain_pqc.a $(ALL_LIBS) -o $@

test_rng: test_rng.c libqorechain_pqc.a
	$(CC) $(ALL_CFLAGS) test_rng.c libqorechain_pqc.a $(ALL_LIBS) -lpthread -o $@

test_inputs: test_inputs.c libqorechain_pqc.a
	$(CC) $(ALL_CFLAGS) test_inputs.c libqorechain_pqc.a $(ALL_LIBS) -o $@

test_keystructure: test_keystructure.c libqorechain_pqc.a
	$(CC) $(ALL_CFLAGS) test_keystructure.c libqorechain_pqc.a $(ALL_LIBS) -o $@

test: test_vectors test_rng test_inputs test_keystructure
	./test_vectors $(if $(VECTORS),$(VECTORS),../vectors/flat.txt)
	./test_vectors ../vectors/signbytes-kat-v3.1.98.flat.txt
	./test_vectors ../vectors/ml-dsa-degenerate.flat.txt
	./test_rng
	./test_inputs
	./test_keystructure ../vectors/key-structure-v2.flat.txt

clean:
	rm -f *.o *.a test_vectors test_rng test_inputs test_keystructure
