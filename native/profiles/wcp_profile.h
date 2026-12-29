#ifndef WCP_PROFILE_H
#define WCP_PROFILE_H

/* Static firmware profile selector (C and GNU Assembler compatible).
 * Build tools generate wcp_profile_generated.h from profiles/<id>/profile.json
 * and pass -DWCP_USE_GENERATED_PROFILE=1 -I <generated_dir>. */

#if defined(WCP_USE_GENERATED_PROFILE)
#include "wcp_profile_generated.h"
#else
#error "Define WCP_USE_GENERATED_PROFILE=1 and -I <generated_dir> (build via tools/build_*.py using profiles/<id>/profile.json)"
#endif

#endif /* WCP_PROFILE_H */
