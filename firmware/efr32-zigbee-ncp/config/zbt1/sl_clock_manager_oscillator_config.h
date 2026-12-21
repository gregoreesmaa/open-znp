/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef SL_CLOCK_MANAGER_OSCILLATOR_CONFIG_H
#define SL_CLOCK_MANAGER_OSCILLATOR_CONFIG_H

#if defined(SL_COMPONENT_CATALOG_PRESENT)
#include "sl_component_catalog.h"
#endif

#define SL_CLOCK_MANAGER_HFXO_EN_ENABLE     1
#define SL_CLOCK_MANAGER_HFXO_EN_DISABLE    0

#if defined(SL_CATALOG_RAIL_LIB_PRESENT)
#define SL_CLOCK_MANAGER_HFXO_EN_AUTO       SL_CLOCK_MANAGER_HFXO_EN_ENABLE
#else
#define SL_CLOCK_MANAGER_HFXO_EN_AUTO       SL_CLOCK_MANAGER_HFXO_EN_DISABLE
#endif

/* Nabu Casa ZBT-1 (EFR32MG21A020F512IM32): 38.4 MHz HFXO, 80 MHz DPLL */
#ifndef SL_CLOCK_MANAGER_HFXO_EN
#define SL_CLOCK_MANAGER_HFXO_EN                              SL_CLOCK_MANAGER_HFXO_EN_ENABLE
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_MODE
#define SL_CLOCK_MANAGER_HFXO_MODE                            HFXO_CFG_MODE_XTAL
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_FREQ
#define SL_CLOCK_MANAGER_HFXO_FREQ                            38400000
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_CTUNE
#define SL_CLOCK_MANAGER_HFXO_CTUNE                           140
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_ENXIDCBIASANA
#define SL_CLOCK_MANAGER_HFXO_ENXIDCBIASANA                   0
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_PRECISION
#define SL_CLOCK_MANAGER_HFXO_PRECISION                       50
#endif

#ifndef SL_CLOCK_MANAGER_CTUNE_MFG_HFXO_EN
#define SL_CLOCK_MANAGER_CTUNE_MFG_HFXO_EN                    1
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_SEPARATE_CTUNEXIANA_CTUNEXOANA_EN
#define SL_CLOCK_MANAGER_HFXO_SEPARATE_CTUNEXIANA_CTUNEXOANA_EN 0
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_CTUNEXIANA
#define SL_CLOCK_MANAGER_HFXO_CTUNEXIANA                      140
#endif

#ifndef SL_CLOCK_MANAGER_HFXO_CTUNEXOANA
#define SL_CLOCK_MANAGER_HFXO_CTUNEXOANA                      140
#endif

#ifndef SL_CLOCK_MANAGER_LFXO_EN
#define SL_CLOCK_MANAGER_LFXO_EN                              0
#endif

#ifndef SL_CLOCK_MANAGER_LFXO_MODE
#define SL_CLOCK_MANAGER_LFXO_MODE                            LFXO_CFG_MODE_XTAL
#endif

#ifndef SL_CLOCK_MANAGER_LFXO_CTUNE
#define SL_CLOCK_MANAGER_LFXO_CTUNE                           63
#endif

#ifndef SL_CLOCK_MANAGER_LFXO_GAIN
#define SL_CLOCK_MANAGER_LFXO_GAIN                            1
#endif

#ifndef SL_CLOCK_MANAGER_LFXO_PRECISION
#define SL_CLOCK_MANAGER_LFXO_PRECISION                       50
#endif

#ifndef SL_CLOCK_MANAGER_LFXO_TIMEOUT
#define SL_CLOCK_MANAGER_LFXO_TIMEOUT                         LFXO_CFG_TIMEOUT_CYCLES4K
#endif

#ifndef SL_CLOCK_MANAGER_CTUNE_MFG_LFXO_EN
#define SL_CLOCK_MANAGER_CTUNE_MFG_LFXO_EN                    1
#endif

#ifndef SL_CLOCK_MANAGER_HFRCO_BAND
#define SL_CLOCK_MANAGER_HFRCO_BAND                           cmuHFRCODPLLFreq_80M0Hz
#endif

#ifndef SL_CLOCK_MANAGER_HFRCO_DPLL_EN
#define SL_CLOCK_MANAGER_HFRCO_DPLL_EN                        1
#endif

/* 38400000 * (3999 + 1) / (1919 + 1) = 80000000 Hz */
#ifndef SL_CLOCK_MANAGER_DPLL_FREQ
#define SL_CLOCK_MANAGER_DPLL_FREQ                            80000000
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_N
#define SL_CLOCK_MANAGER_DPLL_N                               3999
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_M
#define SL_CLOCK_MANAGER_DPLL_M                               1919
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_REFCLK
#define SL_CLOCK_MANAGER_DPLL_REFCLK                          CMU_DPLLREFCLKCTRL_CLKSEL_HFXO
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_EDGE
#define SL_CLOCK_MANAGER_DPLL_EDGE                            cmuDPLLEdgeSel_Fall
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_LOCKMODE
#define SL_CLOCK_MANAGER_DPLL_LOCKMODE                        cmuDPLLLockMode_Phase
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_AUTORECOVER
#define SL_CLOCK_MANAGER_DPLL_AUTORECOVER                     1
#endif

#ifndef SL_CLOCK_MANAGER_DPLL_DITHER
#define SL_CLOCK_MANAGER_DPLL_DITHER                          0
#endif

#ifndef SL_CLOCK_MANAGER_HFRCOEM23_BAND
#define SL_CLOCK_MANAGER_HFRCOEM23_BAND                       cmuHFRCOEM23Freq_19M0Hz
#endif

#ifndef SL_CLOCK_MANAGER_CLKIN0_FREQ
#define SL_CLOCK_MANAGER_CLKIN0_FREQ                          38000000
#endif

#endif /* SL_CLOCK_MANAGER_OSCILLATOR_CONFIG_H */
