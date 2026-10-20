import Rhodium.Gen.Mldsa
/-
Written by formal/lean/generate.py with `rhoc --emit-lean --lean-program-only`:
the kernels of Mldsa whose programs work cell by cell. Not to be edited.
-/

namespace Rhodium.Gen.Mldsa.dsa_add_r4

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mldsa.dsa_add_r4

namespace Rhodium.Gen.Mldsa.dsa_add_r5

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mldsa.dsa_add_r5

namespace Rhodium.Gen.Mldsa.dsa_add_r6

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mldsa.dsa_add_r6

namespace Rhodium.Gen.Mldsa.dsa_add_r7

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mldsa.dsa_add_r7

namespace Rhodium.Gen.Mldsa.dsa_add_r8

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» («A» + «B»))

end Rhodium.Gen.Mldsa.dsa_add_r8

namespace Rhodium.Gen.Mldsa.dsa_high32_r6

def «kernel» («R» : Int) : Int :=
  («high_32» «R»)

end Rhodium.Gen.Mldsa.dsa_high32_r6

namespace Rhodium.Gen.Mldsa.dsa_high32_r8

def «kernel» («R» : Int) : Int :=
  («high_32» «R»)

end Rhodium.Gen.Mldsa.dsa_high32_r8

namespace Rhodium.Gen.Mldsa.dsa_high88_r4

def «kernel» («R» : Int) : Int :=
  («high_88» «R»)

end Rhodium.Gen.Mldsa.dsa_high88_r4

namespace Rhodium.Gen.Mldsa.dsa_low32_r6

def «kernel» («R» : Int) : Int :=
  («low_32» «R»)

end Rhodium.Gen.Mldsa.dsa_low32_r6

namespace Rhodium.Gen.Mldsa.dsa_low32_r8

def «kernel» («R» : Int) : Int :=
  («low_32» «R»)

end Rhodium.Gen.Mldsa.dsa_low32_r8

namespace Rhodium.Gen.Mldsa.dsa_low88_r4

def «kernel» («R» : Int) : Int :=
  («low_88» «R»)

end Rhodium.Gen.Mldsa.dsa_low88_r4

namespace Rhodium.Gen.Mldsa.dsa_makehint32_r6

def «kernel» («W» : Int) («C» : Int) : Int :=
  («makehint_32» «W» «C»)

end Rhodium.Gen.Mldsa.dsa_makehint32_r6

namespace Rhodium.Gen.Mldsa.dsa_makehint32_r8

def «kernel» («W» : Int) («C» : Int) : Int :=
  («makehint_32» «W» «C»)

end Rhodium.Gen.Mldsa.dsa_makehint32_r8

namespace Rhodium.Gen.Mldsa.dsa_makehint88_r4

def «kernel» («W» : Int) («C» : Int) : Int :=
  («makehint_88» «W» «C»)

end Rhodium.Gen.Mldsa.dsa_makehint88_r4

namespace Rhodium.Gen.Mldsa.dsa_matvec_k4_l4

def «kernel» («A0» : Int) («A1» : Int) («A2» : Int) («A3» : Int) («V0» : Int) («V1» : Int) («V2» : Int) («V3» : Int) : Int :=
  («red27» ((((«red46» («A0» * «V0»)) + («red46» («A1» * «V1»))) + («red46» («A2» * «V2»))) + («red46» («A3» * «V3»))))

end Rhodium.Gen.Mldsa.dsa_matvec_k4_l4

namespace Rhodium.Gen.Mldsa.dsa_matvec_k6_l5

def «kernel» («A0» : Int) («A1» : Int) («A2» : Int) («A3» : Int) («A4» : Int) («V0» : Int) («V1» : Int) («V2» : Int) («V3» : Int) («V4» : Int) : Int :=
  («red27» (((((«red46» («A0» * «V0»)) + («red46» («A1» * «V1»))) + («red46» («A2» * «V2»))) + («red46» («A3» * «V3»))) + («red46» («A4» * «V4»))))

end Rhodium.Gen.Mldsa.dsa_matvec_k6_l5

namespace Rhodium.Gen.Mldsa.dsa_matvec_k8_l7

def «kernel» («A0» : Int) («A1» : Int) («A2» : Int) («A3» : Int) («A4» : Int) («A5» : Int) («A6» : Int) («V0» : Int) («V1» : Int) («V2» : Int) («V3» : Int) («V4» : Int) («V5» : Int) («V6» : Int) : Int :=
  («red27» (((((((«red46» («A0» * «V0»)) + («red46» («A1» * «V1»))) + («red46» («A2» * «V2»))) + («red46» («A3» * «V3»))) + («red46» («A4» * «V4»))) + («red46» («A5» * «V5»))) + («red46» («A6» * «V6»))))

end Rhodium.Gen.Mldsa.dsa_matvec_k8_l7

namespace Rhodium.Gen.Mldsa.dsa_p2rhigh_r4

def «kernel» («R» : Int) : Int :=
  («p2r_high» «R»)

end Rhodium.Gen.Mldsa.dsa_p2rhigh_r4

namespace Rhodium.Gen.Mldsa.dsa_p2rhigh_r6

def «kernel» («R» : Int) : Int :=
  («p2r_high» «R»)

end Rhodium.Gen.Mldsa.dsa_p2rhigh_r6

namespace Rhodium.Gen.Mldsa.dsa_p2rhigh_r8

def «kernel» («R» : Int) : Int :=
  («p2r_high» «R»)

end Rhodium.Gen.Mldsa.dsa_p2rhigh_r8

namespace Rhodium.Gen.Mldsa.dsa_p2rlow_r4

def «kernel» («R» : Int) : Int :=
  («p2r_low» «R»)

end Rhodium.Gen.Mldsa.dsa_p2rlow_r4

namespace Rhodium.Gen.Mldsa.dsa_p2rlow_r6

def «kernel» («R» : Int) : Int :=
  («p2r_low» «R»)

end Rhodium.Gen.Mldsa.dsa_p2rlow_r6

namespace Rhodium.Gen.Mldsa.dsa_p2rlow_r8

def «kernel» («R» : Int) : Int :=
  («p2r_low» «R»)

end Rhodium.Gen.Mldsa.dsa_p2rlow_r8

namespace Rhodium.Gen.Mldsa.dsa_pmul_r4

def «kernel» («C» : Int) («S» : Int) : Int :=
  («red46» («C» * «S»))

end Rhodium.Gen.Mldsa.dsa_pmul_r4

namespace Rhodium.Gen.Mldsa.dsa_pmul_r5

def «kernel» («C» : Int) («S» : Int) : Int :=
  («red46» («C» * «S»))

end Rhodium.Gen.Mldsa.dsa_pmul_r5

namespace Rhodium.Gen.Mldsa.dsa_pmul_r6

def «kernel» («C» : Int) («S» : Int) : Int :=
  («red46» («C» * «S»))

end Rhodium.Gen.Mldsa.dsa_pmul_r6

namespace Rhodium.Gen.Mldsa.dsa_pmul_r7

def «kernel» («C» : Int) («S» : Int) : Int :=
  («red46» («C» * «S»))

end Rhodium.Gen.Mldsa.dsa_pmul_r7

namespace Rhodium.Gen.Mldsa.dsa_pmul_r8

def «kernel» («C» : Int) («S» : Int) : Int :=
  («red46» («C» * «S»))

end Rhodium.Gen.Mldsa.dsa_pmul_r8

namespace Rhodium.Gen.Mldsa.dsa_sub_r4

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» ((«A» - «B») + (8380417 : Int)))

end Rhodium.Gen.Mldsa.dsa_sub_r4

namespace Rhodium.Gen.Mldsa.dsa_sub_r6

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» ((«A» - «B») + (8380417 : Int)))

end Rhodium.Gen.Mldsa.dsa_sub_r6

namespace Rhodium.Gen.Mldsa.dsa_sub_r8

def «kernel» («A» : Int) («B» : Int) : Int :=
  («red_sub» ((«A» - «B») + (8380417 : Int)))

end Rhodium.Gen.Mldsa.dsa_sub_r8

namespace Rhodium.Gen.Mldsa.dsa_usehint32_r6

def «kernel» («H» : Int) («R» : Int) : Int :=
  («usehint_32» «H» «R»)

end Rhodium.Gen.Mldsa.dsa_usehint32_r6

namespace Rhodium.Gen.Mldsa.dsa_usehint32_r8

def «kernel» («H» : Int) («R» : Int) : Int :=
  («usehint_32» «H» «R»)

end Rhodium.Gen.Mldsa.dsa_usehint32_r8

namespace Rhodium.Gen.Mldsa.dsa_usehint88_r4

def «kernel» («H» : Int) («R» : Int) : Int :=
  («usehint_88» «H» «R»)

end Rhodium.Gen.Mldsa.dsa_usehint88_r4

-- Not cell by cell (a gather, a fold), so not here: dsa_count_r4, dsa_count_r6, dsa_count_r8, dsa_intt_r4, dsa_intt_r5, dsa_intt_r6, dsa_intt_r7, dsa_intt_r8, dsa_lownorm32_r6, dsa_lownorm32_r8, dsa_lownorm88_r4, dsa_norm_r4, dsa_norm_r5, dsa_norm_r6, dsa_norm_r7, dsa_norm_r8, dsa_ntt13_r4, dsa_ntt13_r6, dsa_ntt13_r8, dsa_ntt_r1, dsa_ntt_r4, dsa_ntt_r5, dsa_ntt_r6, dsa_ntt_r7, dsa_ntt_r8.
