#ifndef WCP_PROFILE_H
#define WCP_PROFILE_H

/* Static firmware profile selector (C and GNU Assembler compatible).
 * Defaults to WCP_PROFILE_P0916 when no WCP_PROFILE_* macro is defined. */

#if !defined(WCP_PROFILE_P0916) && !defined(WCP_PROFILE_K0730_052PROD) && !defined(WCP_PROFILE_K0730_053PROD) && !defined(WCP_PROFILE_AU57X_K3663) && !defined(WCP_PROFILE_AUG22_MU1438) && !defined(WCP_PROFILE_AU57X_K1006_2)
#define WCP_PROFILE_P0916 1
#endif

#if (defined(WCP_PROFILE_P0916) + defined(WCP_PROFILE_K0730_052PROD) + defined(WCP_PROFILE_K0730_053PROD) + defined(WCP_PROFILE_AU57X_K3663) + defined(WCP_PROFILE_AUG22_MU1438) + defined(WCP_PROFILE_AU57X_K1006_2)) > 1
#error "Define at most one WCP_PROFILE_* firmware profile macro"
#endif

#if defined(WCP_PROFILE_P0916)
#include "wcp_profile_p0916.h"
#elif defined(WCP_PROFILE_K0730_052PROD)
#include "wcp_profile_k0730_052prod.h"
#elif defined(WCP_PROFILE_AU57X_K3663)
#include "wcp_profile_au57x_k3663.h"
#elif defined(WCP_PROFILE_AUG22_MU1438)
#include "wcp_profile_aug22_mu1438.h"
#elif defined(WCP_PROFILE_AU57X_K1006_2)
#include "wcp_profile_au57x_k1006_2.h"
#elif defined(WCP_PROFILE_K0730_053PROD)
#error "WCP_PROFILE_K0730_053PROD is reserved; complete static profile before building"
#else
#error "Unsupported WCP_PROFILE_* selection"
#endif

#endif /* WCP_PROFILE_H */
