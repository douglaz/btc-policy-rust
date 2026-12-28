import BtcCodec

namespace PolicyProofs

open BtcCodec

/-- CHN-19 exact Bitcoin Core default dust thresholds. -/
theorem dust_p2wpkh_exact (h : List UInt8) (hlen : h.length = 20) :
    dustThreshold (0x00 :: 0x14 :: h) = 294 :=
  dustThreshold_p2wpkh h hlen

theorem dust_p2wsh_exact (h : List UInt8) (hlen : h.length = 32) :
    dustThreshold (0x00 :: 0x20 :: h) = 330 :=
  dustThreshold_p2wsh h hlen

theorem dust_p2tr_exact (h : List UInt8) (hlen : h.length = 32) :
    dustThreshold (0x51 :: 0x20 :: h) = 330 :=
  dustThreshold_p2tr h hlen

theorem dust_p2sh_exact (h : List UInt8) (hlen : h.length = 20) :
    dustThreshold (0xa9 :: 0x14 :: h ++ [0x87]) = 540 :=
  dustThreshold_p2sh h hlen

theorem dust_p2pkh_exact (h : List UInt8) (hlen : h.length = 20) :
    dustThreshold (0x76 :: 0xa9 :: 0x14 :: h ++ [0x88, 0xac]) = 546 :=
  dustThreshold_p2pkh h hlen

theorem dust_op_return_zero (payload : List UInt8) :
    dustThreshold (0x6a :: payload) = 0 :=
  dustThreshold_opReturn payload

end PolicyProofs
