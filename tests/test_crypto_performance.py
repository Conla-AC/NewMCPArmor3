# -*- coding: utf-8 -*-
from __future__ import print_function
import os,sys,random,unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.utils import crypto_v2 as crypto


def original_quarter(state,a,b,c,d):
    rot=crypto._rotl32
    state[a]=(state[a]+state[b])&0xffffffff;state[d]=rot(state[d]^state[a],16)
    state[c]=(state[c]+state[d])&0xffffffff;state[b]=rot(state[b]^state[c],12)
    state[a]=(state[a]+state[b])&0xffffffff;state[d]=rot(state[d]^state[a],8)
    state[c]=(state[c]+state[d])&0xffffffff;state[b]=rot(state[b]^state[c],7)


class CryptoPerformanceTests(unittest.TestCase):
    def test_quarter_exact_original(self):
        rng=random.Random(123)
        for _ in range(512):
            a=[rng.getrandbits(32) for _ in range(16)];b=list(a)
            indices=rng.sample(list(range(16)),4)
            original_quarter(a,*indices);crypto._quarter(b,*indices)
            self.assertEqual(a,b)

    def test_encrypt_exact_and_roundtrip(self):
        optimized=crypto._quarter
        try:
            for size in (0,1,63,64,65,1024,65536):
                rng=random.Random(size)
                raw=crypto._join_bytes(rng.randrange(256) for _ in range(size))
                key=b'k'*32;nonce=b'n'*24
                crypto._quarter=original_quarter;random.seed(17)
                baseline=crypto.encrypt_payload(raw,key,nonce,b'brand')
                crypto._quarter=optimized;random.seed(17)
                changed=crypto.encrypt_payload(raw,key,nonce,b'brand')
                self.assertEqual(changed,baseline)
                self.assertEqual(crypto.decrypt_payload(changed,key,nonce,b'brand'),raw)
        finally:crypto._quarter=optimized

    def test_xor_original(self):
        for a,b in [(b'abc',b'xyz'),(b'\x00\xff',b'\xff\x00'),(b'',b'')]:
            expected=crypto._join_bytes([crypto._byte_at(a,i)^crypto._byte_at(b,i) for i in range(len(a))])
            self.assertEqual(crypto._xor_bytes(a,b),expected)


if __name__=='__main__':unittest.main()
