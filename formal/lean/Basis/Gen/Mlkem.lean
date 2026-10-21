/-
Written by `rhoc --emit-lean` from mlkem.rho: its functions over the
integers. Not to be edited; written again from the source.
-/

namespace Basis.Gen.Mlkem

def «red_sub» («X» : Int) : Int :=
  («X» - ((3329 : Int) * (if «X» ≥ (3329 : Int) then (1 : Int) else 0)))

def «red24_int» («X» : Int) : Int :=
  («red_sub» («X» - (((«X» * (20642678 : Int)) / (68719476736 : Int)) * (3329 : Int))))

def «rfix» («R» : Int) : Int :=
  ((«R» + ((3329 : Int) * (if «R» < (0 : Int) then (1 : Int) else 0))) - ((3329 : Int) * (if «R» ≥ (3329 : Int) then (1 : Int) else 0)))

-- `red24` (line 44) is not emitted: the literal 0.00030039050765 is not a whole number.

def «combine» («F» : Int) («FP» : Int) («T» : Int) («U» : Int) : Int :=
  («red_sub» (((if «U» < (1 : Int) then (1 : Int) else 0) * («F» + «T»)) + ((if «U» > (0 : Int) then (1 : Int) else 0) * ((«FP» - «T») + (3329 : Int)))))

-- `butterfly` (line 57) is not emitted: a call of `red24`, which is not emitted.

-- `layer` (line 62) is not emitted: `⌷`.

def «isum» («F» : Int) («FP» : Int) («U» : Int) : Int :=
  («red_sub» (((if «U» < (1 : Int) then (1 : Int) else 0) * («F» + «FP»)) + ((if «U» > (0 : Int) then (1 : Int) else 0) * ((«F» - «FP») + (3329 : Int)))))

def «ipick» («R» : Int) («ZR» : Int) («U» : Int) : Int :=
  (((if «U» < (1 : Int) then (1 : Int) else 0) * «R») + ((if «U» > (0 : Int) then (1 : Int) else 0) * «ZR»))

-- `ibutterfly` (line 77) is not emitted: a call of `red24`, which is not emitted.

-- `ilayer` (line 83) is not emitted: `⌷`.

def «bsum» («AB» : Int) («GAP» : Int) («ABP» : Int) («APB» : Int) («OD» : Int) : Int :=
  («red_sub» (((if «OD» < (1 : Int) then (1 : Int) else 0) * («AB» + «GAP»)) + ((if «OD» > (0 : Int) then (1 : Int) else 0) * («ABP» + «APB»))))

-- `bmul` (line 97) is not emitted: a call of `red24`, which is not emitted.

end Basis.Gen.Mlkem
