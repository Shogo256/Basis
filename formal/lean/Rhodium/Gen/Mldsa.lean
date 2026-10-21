/-
Written by `rhoc --emit-lean` from mldsa.rho: its functions over the
integers. Not to be edited; written again from the source.
-/

namespace Rhodium.Gen.Mldsa

def «red_sub» («X» : Int) : Int :=
  («X» - ((8380417 : Int) * (if «X» ≥ (8380417 : Int) then (1 : Int) else 0)))

def «fold23» («X» : Int) : Int :=
  (((«X» / (8388608 : Int)) * (8191 : Int)) + («X» - ((«X» / (8388608 : Int)) * (8388608 : Int))))

def «barrett39» («Y» : Int) : Int :=
  («red_sub» («Y» - (((«Y» * (65600 : Int)) / (549755813888 : Int)) * (8380417 : Int))))

def «red46» («X» : Int) : Int :=
  («barrett39» («fold23» «X»))

def «red27» («X» : Int) : Int :=
  («red_sub» («fold23» «X»))

def «combine» («F» : Int) («FP» : Int) («T» : Int) («U» : Int) : Int :=
  («red_sub» (((if «U» < (1 : Int) then (1 : Int) else 0) * («F» + «T»)) + ((if «U» > (0 : Int) then (1 : Int) else 0) * ((«FP» - «T») + (8380417 : Int)))))

def «butterfly» («F» : Int) («FP» : Int) («Z» : Int) («U» : Int) : Int :=
  («combine» «F» «FP» («red46» («Z» * (((if «U» > (0 : Int) then (1 : Int) else 0) * «F») + ((if «U» < (1 : Int) then (1 : Int) else 0) * «FP»)))) «U»)

-- `layer` (line 58) is not emitted: `⌷`.

def «isum» («F» : Int) («FP» : Int) («U» : Int) : Int :=
  («red_sub» (((if «U» < (1 : Int) then (1 : Int) else 0) * («F» + «FP»)) + ((if «U» > (0 : Int) then (1 : Int) else 0) * ((«F» - «FP») + (8380417 : Int)))))

def «ipick» («R» : Int) («ZR» : Int) («U» : Int) : Int :=
  (((if «U» < (1 : Int) then (1 : Int) else 0) * «R») + ((if «U» > (0 : Int) then (1 : Int) else 0) * «ZR»))

def «ibutterfly» («F» : Int) («FP» : Int) («Z» : Int) («U» : Int) : Int :=
  let «R» := («isum» «F» «FP» «U»)
  («ipick» «R» («red46» («Z» * «R»)) «U»)

-- `ilayer` (line 78) is not emitted: `⌷`.

def «p2r_high» («R» : Int) : Int :=
  ((«R» + (4095 : Int)) / (8192 : Int))

def «p2r_low» («R» : Int) : Int :=
  («R» - (((«R» + (4095 : Int)) / (8192 : Int)) * (8192 : Int)))

def «quot_88» («R» : Int) : Int :=
  let «Q0» := (((«R» + (95231 : Int)) * (738919104 : Int)) / (140737488355328 : Int))
  («Q0» + (if ((«R» + (95231 : Int)) - («Q0» * (190464 : Int))) ≥ (190464 : Int) then (1 : Int) else 0))

def «high_88» («R» : Int) : Int :=
  let «Q1» := («quot_88» «R»)
  («Q1» - ((44 : Int) * (if «Q1» ≥ (44 : Int) then (1 : Int) else 0)))

def «low_88» («R» : Int) : Int :=
  let «Q1» := («quot_88» «R»)
  ((«R» - («Q1» * (190464 : Int))) - (if «Q1» ≥ (44 : Int) then (1 : Int) else 0))

def «quot_32» («R» : Int) : Int :=
  let «Q0» := (((«R» + (261887 : Int)) * (268697856 : Int)) / (140737488355328 : Int))
  («Q0» + (if ((«R» + (261887 : Int)) - («Q0» * (523776 : Int))) ≥ (523776 : Int) then (1 : Int) else 0))

def «high_32» («R» : Int) : Int :=
  let «Q1» := («quot_32» «R»)
  («Q1» - ((16 : Int) * (if «Q1» ≥ (16 : Int) then (1 : Int) else 0)))

def «low_32» («R» : Int) : Int :=
  let «Q1» := («quot_32» «R»)
  ((«R» - («Q1» * (523776 : Int))) - (if «Q1» ≥ (16 : Int) then (1 : Int) else 0))

def «makehint_88» («W» : Int) («C» : Int) : Int :=
  let «H0» := («high_88» «W»)
  let «H1» := («high_88» («red_sub» («W» + «C»)))
  ((if «H1» > «H0» then (1 : Int) else 0) + (if «H0» > «H1» then (1 : Int) else 0))

def «makehint_32» («W» : Int) («C» : Int) : Int :=
  let «H0» := («high_32» «W»)
  let «H1» := («high_32» («red_sub» («W» + «C»)))
  ((if «H1» > «H0» then (1 : Int) else 0) + (if «H0» > «H1» then (1 : Int) else 0))

def «usehint_88» («H» : Int) («R» : Int) : Int :=
  let «R1» := («high_88» «R»)
  let «R0» := («low_88» «R»)
  let «V» := ((«R1» + («H» * (if «R0» > (0 : Int) then (1 : Int) else 0))) - («H» * (if «R0» ≤ (0 : Int) then (1 : Int) else 0)))
  ((«V» + ((44 : Int) * (if «V» < (0 : Int) then (1 : Int) else 0))) - ((44 : Int) * (if «V» ≥ (44 : Int) then (1 : Int) else 0)))

def «usehint_32» («H» : Int) («R» : Int) : Int :=
  let «R1» := («high_32» «R»)
  let «R0» := («low_32» «R»)
  let «V» := ((«R1» + («H» * (if «R0» > (0 : Int) then (1 : Int) else 0))) - («H» * (if «R0» ≤ (0 : Int) then (1 : Int) else 0)))
  ((«V» + ((16 : Int) * (if «V» < (0 : Int) then (1 : Int) else 0))) - ((16 : Int) * (if «V» ≥ (16 : Int) then (1 : Int) else 0)))

def «centred» («X» : Int) : Int :=
  (((«X» - ((8380417 : Int) * (if «X» > (4190208 : Int) then (1 : Int) else 0)))).natAbs : Int)

end Rhodium.Gen.Mldsa
