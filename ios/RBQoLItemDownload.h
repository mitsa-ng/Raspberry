#ifndef RB_QOL_ITEM_DOWNLOAD_H
#define RB_QOL_ITEM_DOWNLOAD_H

#include "RBQoLShopScrollBar.h"

#ifdef __OBJC__
#import <Foundation/Foundation.h>
/// Returns the server's HTTPS origin ("https://host[:port]"), or nil while no endpoint is active.
typedef NSString *_Nullable (^RBQoLItemDownloadOriginProvider)(void);

/// Optional QoL "item-download": a "download all item resources" button on Settings → Manage Storage
/// (NaSettingCleanLayer). Hooks the layer's init and destructor vtable slots (UUID-locked RVAs, stock values
/// checked). Returns 0 when installed.
int RBQoLItemDownloadInstall(const rb_ios_qol_image *_Nullable img, RBQoLItemDownloadOriginProvider _Nonnull origin);
#endif

#endif
