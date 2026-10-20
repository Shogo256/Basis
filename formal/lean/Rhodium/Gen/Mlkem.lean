/-
Written by `rhoc --emit-lean` from mlkem.rho: its functions over the
integers. Not to be edited; written again from the source.
-/

namespace Rhodium.Gen.Mlkem

def «red_sub» («X» : Int) : Int :=
  («X» - ((3329 : Int) * (if «X» ≥ (3329 : Int) then (1 : Int) else 0)))

def «fold16» («X» : Int) : Int :=
  (((«X» / (65536 : Int)) * (2285 : Int)) + («X» - ((«X» / (65536 : Int)) * (65536 : Int))))

def «barrett» («Y» : Int) : Int :=
  («red_sub» («Y» - (((«Y» * (5039 : Int)) / (16777216 : Int)) * (3329 : Int))))

def «red24» («X» : Int) : Int :=
  («barrett» («fold16» («fold16» «X»)))

def «combine» («F» : Int) («FP» : Int) («T» : Int) («U» : Int) : Int :=
  («red_sub» (((if «U» < (1 : Int) then (1 : Int) else 0) * («F» + «T»)) + ((if «U» > (0 : Int) then (1 : Int) else 0) * ((«FP» - «T») + (3329 : Int)))))

def «butterfly» («F» : Int) («FP» : Int) («Z» : Int) («U» : Int) : Int :=
  («combine» «F» «FP» («red24» («Z» * (((if «U» > (0 : Int) then (1 : Int) else 0) * «F») + ((if «U» < (1 : Int) then (1 : Int) else 0) * «FP»)))) «U»)

-- `layer` (line 49) is not emitted: `⌷`.

def «isum» («F» : Int) («FP» : Int) («U» : Int) : Int :=
  («red_sub» (((if «U» < (1 : Int) then (1 : Int) else 0) * («F» + «FP»)) + ((if «U» > (0 : Int) then (1 : Int) else 0) * ((«F» - «FP») + (3329 : Int)))))

def «ipick» («R» : Int) («ZR» : Int) («U» : Int) : Int :=
  (((if «U» < (1 : Int) then (1 : Int) else 0) * «R») + ((if «U» > (0 : Int) then (1 : Int) else 0) * «ZR»))

def «ibutterfly» («F» : Int) («FP» : Int) («Z» : Int) («U» : Int) : Int :=
  let «R» := («isum» «F» «FP» «U»)
  («ipick» «R» («red24» («Z» * «R»)) «U»)

-- `ilayer` (line 70) is not emitted: `⌷`.

def «bsum» («AB» : Int) («GAP» : Int) («ABP» : Int) («APB» : Int) («OD» : Int) : Int :=
  («red_sub» (((if «OD» < (1 : Int) then (1 : Int) else 0) * («AB» + «GAP»)) + ((if «OD» > (0 : Int) then (1 : Int) else 0) * («ABP» + «APB»))))

def «bmul» («A» : Int) («AP» : Int) («B» : Int) («BP» : Int) («OD» : Int) («GM» : Int) : Int :=
  let «AB» := («red24» («A» * «B»))
  let «APBP» := («red24» («AP» * «BP»))
  let «ABP» := («red24» («A» * «BP»))
  let «APB» := («red24» («AP» * «B»))
  («bsum» «AB» («red24» («APBP» * «GM»)) «ABP» «APB» «OD»)

end Rhodium.Gen.Mlkem
