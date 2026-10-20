import Rhodium.Gen.Mlkem
/-
Written by formal/lean/generate.py with `rhoc --emit-lean --lean-program-only`:
the kernels of Mlkem whose programs work cell by cell. Not to be edited.
-/

namespace Rhodium.Gen.Mlkem.add_k1

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mlkem.add_k1

namespace Rhodium.Gen.Mlkem.add_k2

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mlkem.add_k2

namespace Rhodium.Gen.Mlkem.add_k3

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mlkem.add_k3

namespace Rhodium.Gen.Mlkem.add_k4

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mlkem.add_k4

namespace Rhodium.Gen.Mlkem.compress_d10_k2

def «kernel» («X» : Int) : Int :=
  let «C» := (((«X» * (1024 : Int)) + (1664 : Int)) / (3329 : Int))
  («C» - ((«C» / (1024 : Int)) * (1024 : Int)))

end Rhodium.Gen.Mlkem.compress_d10_k2

namespace Rhodium.Gen.Mlkem.compress_d10_k3

def «kernel» («X» : Int) : Int :=
  let «C» := (((«X» * (1024 : Int)) + (1664 : Int)) / (3329 : Int))
  («C» - ((«C» / (1024 : Int)) * (1024 : Int)))

end Rhodium.Gen.Mlkem.compress_d10_k3

namespace Rhodium.Gen.Mlkem.compress_d11_k4

def «kernel» («X» : Int) : Int :=
  let «C» := (((«X» * (2048 : Int)) + (1664 : Int)) / (3329 : Int))
  («C» - ((«C» / (2048 : Int)) * (2048 : Int)))

end Rhodium.Gen.Mlkem.compress_d11_k4

namespace Rhodium.Gen.Mlkem.compress_d1_k1

def «kernel» («X» : Int) : Int :=
  let «C» := (((«X» * (2 : Int)) + (1664 : Int)) / (3329 : Int))
  («C» - ((«C» / (2 : Int)) * (2 : Int)))

end Rhodium.Gen.Mlkem.compress_d1_k1

namespace Rhodium.Gen.Mlkem.compress_d4_k1

def «kernel» («X» : Int) : Int :=
  let «C» := (((«X» * (16 : Int)) + (1664 : Int)) / (3329 : Int))
  («C» - ((«C» / (16 : Int)) * (16 : Int)))

end Rhodium.Gen.Mlkem.compress_d4_k1

namespace Rhodium.Gen.Mlkem.compress_d5_k1

def «kernel» («X» : Int) : Int :=
  let «C» := (((«X» * (32 : Int)) + (1664 : Int)) / (3329 : Int))
  («C» - ((«C» / (32 : Int)) * (32 : Int)))

end Rhodium.Gen.Mlkem.compress_d5_k1

namespace Rhodium.Gen.Mlkem.decompress_d10_k2

def «kernel» («Y» : Int) : Int :=
  (((«Y» * (3329 : Int)) + (512 : Int)) / (1024 : Int))

end Rhodium.Gen.Mlkem.decompress_d10_k2

namespace Rhodium.Gen.Mlkem.decompress_d10_k3

def «kernel» («Y» : Int) : Int :=
  (((«Y» * (3329 : Int)) + (512 : Int)) / (1024 : Int))

end Rhodium.Gen.Mlkem.decompress_d10_k3

namespace Rhodium.Gen.Mlkem.decompress_d11_k4

def «kernel» («Y» : Int) : Int :=
  (((«Y» * (3329 : Int)) + (1024 : Int)) / (2048 : Int))

end Rhodium.Gen.Mlkem.decompress_d11_k4

namespace Rhodium.Gen.Mlkem.decompress_d1_k1

def «kernel» («Y» : Int) : Int :=
  (((«Y» * (3329 : Int)) + (1 : Int)) / (2 : Int))

end Rhodium.Gen.Mlkem.decompress_d1_k1

namespace Rhodium.Gen.Mlkem.decompress_d4_k1

def «kernel» («Y» : Int) : Int :=
  (((«Y» * (3329 : Int)) + (8 : Int)) / (16 : Int))

end Rhodium.Gen.Mlkem.decompress_d4_k1

namespace Rhodium.Gen.Mlkem.decompress_d5_k1

def «kernel» («Y» : Int) : Int :=
  (((«Y» * (3329 : Int)) + (16 : Int)) / (32 : Int))

end Rhodium.Gen.Mlkem.decompress_d5_k1

namespace Rhodium.Gen.Mlkem.sub_k1

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» ((«A» - «B») + (3329 : Int)))

end Rhodium.Gen.Mlkem.sub_k1

-- Not cell by cell (a gather, a fold), so not here: basemul_k2, basemul_k3, basemul_k4, inner_k2, inner_k3, inner_k4, intt_k1, intt_k2, intt_k3, intt_k4, matvec_k2, matvec_k3, matvec_k4, ntt_k2, ntt_k3, ntt_k4.
