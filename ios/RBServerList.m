#import "RBServerList.h"

#import "RBEndpoint.h"

static NSString *const RBServerListSavedName = @"servers.json";
static NSString *const RBServerListNextName = @"endpoint-next.json";
static NSString *const RBServerListLastName = @"endpoint-last.json";

// What this run connected to (startDescriptor), or nil for the IPA's server.
static NSData *RBServerListRunning;

#if RB_SERVER_LIST_TESTING
static NSURL *RBServerListTestingDirectory;
static NSURL *RBServerListTestingBuiltInURL;

void RBServerListSetTestingStorage(NSURL *directory, NSURL *_Nullable builtInURL) {
    RBServerListTestingDirectory = directory;
    RBServerListTestingBuiltInURL = builtInURL;
    RBServerListRunning = nil;
}
#endif

static NSURL *_Nullable RBServerListFileURL(NSString *name) {
    NSURL *directory = nil;
#if RB_SERVER_LIST_TESTING
    directory = RBServerListTestingDirectory;
#endif
    if (directory == nil) {
        NSURL *support = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                              inDomains:NSUserDomainMask]
                             .firstObject;
        directory = [support URLByAppendingPathComponent:@"raspberry" isDirectory:YES];
    }
    return [directory URLByAppendingPathComponent:name isDirectory:NO];
}

// naot-client: a file the IPA ships next to endpoint.json (raspberry/<name>), or nil.
static NSURL *_Nullable RBServerListBundleURL(NSString *name) {
#if RB_SERVER_LIST_TESTING
    if (RBServerListTestingDirectory != nil) {
        return [RBServerListTestingBuiltInURL.URLByDeletingLastPathComponent URLByAppendingPathComponent:name];
    }
#endif
    return [[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"raspberry" isDirectory:YES]
        URLByAppendingPathComponent:name
                        isDirectory:NO];
}

static NSURL *_Nullable RBServerListBuiltInURL(void) {
#if RB_SERVER_LIST_TESTING
    if (RBServerListTestingDirectory != nil) {
        return RBServerListTestingBuiltInURL;
    }
#endif
    return [[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"raspberry" isDirectory:YES]
        URLByAppendingPathComponent:@"endpoint.json"
                        isDirectory:NO];
}

// The file's descriptor when it is a valid endpoint.
static NSData *_Nullable RBServerListReadValid(NSURL *_Nullable url) {
    NSData *data = url != nil ? [NSData dataWithContentsOfURL:url] : nil;
    return [RBEndpoint endpointWithJSONData:data error:nil] != nil ? data : nil;
}

static BOOL RBServerListWrite(NSString *name, NSData *data) {
    NSURL *url = RBServerListFileURL(name);
    if (url == nil ||
        ![NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent
                                withIntermediateDirectories:YES
                                                 attributes:nil
                                                      error:nil]) {
        return NO;
    }
    return [data writeToURL:url options:NSDataWritingAtomic | NSDataWritingFileProtectionNone error:nil];
}

static void RBServerListDelete(NSString *name) {
    NSURL *url = RBServerListFileURL(name);
    if (url != nil) {
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
    }
}

// The list is a file, not NSUserDefaults: a server switch exits right after saving, before defaults reach disk.
static void RBServerListWriteSaved(NSArray *list) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:list options:0 error:nil];
    if (data != nil) {
        RBServerListWrite(RBServerListSavedName, data);
    }
}

static NSString *RBServerListTrim(NSString *value) {
    return [value stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

// The index of the entry for host/ports, whatever its name, or NSNotFound.
static NSUInteger RBServerListIndex(NSArray<NSDictionary *> *list, NSString *host, NSString *ports) {
    for (NSUInteger i = 0; i < list.count; i++) {
        if ([list[i][@"host"] isEqualToString:host] && [list[i][@"ports"] isEqualToString:ports]) {
            return i;
        }
    }
    return NSNotFound;
}

static void RBServerListRemoveAll(NSMutableArray<NSDictionary *> *list, NSString *host, NSString *ports) {
    NSUInteger i;
    while ((i = RBServerListIndex(list, host, ports)) != NSNotFound) {
        [list removeObjectAtIndex:i];
    }
}

@implementation RBServerList

+ (NSArray<NSDictionary<NSString *, NSString *> *> *)savedServers {
    NSData *data = [NSData dataWithContentsOfURL:RBServerListFileURL(RBServerListSavedName)];
    if (data == nil) {
        // naot-client: until the player has a list of their own, the IPA's presets (raspberry/servers.json).
        data = [NSData dataWithContentsOfURL:RBServerListBundleURL(@"servers.json")];
    }
    id raw = data != nil ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![raw isKindOfClass:NSArray.class]) {
        return @[];
    }
    NSMutableArray *out = [NSMutableArray array];
    for (id item in raw) {
        if (![item isKindOfClass:NSDictionary.class]) {
            continue;
        }
        NSString *host = item[@"host"];
        NSString *ports = item[@"ports"];
        NSString *name = item[@"name"];
        if ([host isKindOfClass:NSString.class] && host.length > 0) {
            [out addObject:@{
                @"host" : host,
                @"ports" : [ports isKindOfClass:NSString.class] ? ports : @"",
                @"name" : [name isKindOfClass:NSString.class] ? RBServerListTrim(name) : @""
            }];
        }
    }
    return out;
}

+ (nullable NSData *)descriptorForHost:(NSString *)host ports:(NSString *)ports {
    NSString *trimmedHost = [host stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmedHost.length == 0) {
        return nil;
    }
    NSMutableDictionary *map = [@{@"80" : @80, @"443" : @443, @"10000" : @10000, @"10123" : @10123} mutableCopy];
    NSString *trimmedPorts = [ports stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmedPorts.length > 0) {
        for (NSString *pair in [trimmedPorts componentsSeparatedByString:@","]) {
            NSArray<NSString *> *kv = [pair componentsSeparatedByString:@"="];
            if (kv.count != 2) {
                return nil;
            }
            NSString *client = [kv[0] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSString *server = [kv[1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSInteger value = server.integerValue;
            if (map[client] == nil || value < 1 || value > 65535 ||
                ![server isEqualToString:[NSString stringWithFormat:@"%ld", (long)value]]) {
                return nil;
            }
            map[client] = @(value);
        }
    }
    NSDictionary *descriptor = @{@"v" : @1, @"host" : trimmedHost, @"ports" : map};
    NSData *data = [NSJSONSerialization dataWithJSONObject:descriptor options:NSJSONWritingSortedKeys error:nil];
    if (data == nil || [RBEndpoint endpointWithJSONData:data error:nil] == nil) {
        return nil;
    }
    return data;
}

+ (BOOL)saveServerWithHost:(NSString *)host ports:(NSString *)ports name:(NSString *)name {
    if ([self descriptorForHost:host ports:ports] == nil) {
        return NO;
    }
    NSDictionary *entry =
        @{@"host" : RBServerListTrim(host), @"ports" : RBServerListTrim(ports), @"name" : RBServerListTrim(name ?: @"")};
    NSMutableArray *list = [[self savedServers] mutableCopy];
    RBServerListRemoveAll(list, entry[@"host"], entry[@"ports"]);
    [list addObject:entry];
    RBServerListWriteSaved(list);
    return YES;
}

+ (BOOL)replaceServerWithHost:(NSString *)oldHost
                        ports:(NSString *)oldPorts
                     withHost:(NSString *)host
                        ports:(NSString *)ports
                         name:(NSString *)name {
    NSData *oldData = [self descriptorForHost:oldHost ports:oldPorts];
    NSData *newData = [self descriptorForHost:host ports:ports];
    if (newData == nil) {
        return NO;
    }
    NSDictionary *entry =
        @{@"host" : RBServerListTrim(host), @"ports" : RBServerListTrim(ports), @"name" : RBServerListTrim(name ?: @"")};
    NSMutableArray *list = [[self savedServers] mutableCopy];
    NSUInteger index = RBServerListIndex(list, oldHost, oldPorts);
    if (index == NSNotFound) {
        return NO;
    }
    list[index] = entry;
    for (NSUInteger i = list.count; i-- > 0;) {
        if (i != index && [list[i][@"host"] isEqualToString:entry[@"host"]] &&
            [list[i][@"ports"] isEqualToString:entry[@"ports"]]) {
            [list removeObjectAtIndex:i];
        }
    }
    RBServerListWriteSaved(list);
    if (oldData == nil) {
        return YES;
    }
    if ([[NSData dataWithContentsOfURL:RBServerListFileURL(RBServerListLastName)] isEqualToData:oldData]) {
        RBServerListWrite(RBServerListLastName, newData);
    }
    if ([[NSData dataWithContentsOfURL:RBServerListFileURL(RBServerListNextName)] isEqualToData:oldData] ||
        [RBServerListRunning isEqualToData:oldData]) {
        return RBServerListWrite(RBServerListNextName, newData);
    }
    return YES;
}

+ (void)removeServerWithHost:(NSString *)host ports:(NSString *)ports {
    NSData *data = [self descriptorForHost:host ports:ports];
    if (data != nil) {
        for (NSString *name in @[ RBServerListNextName, RBServerListLastName ]) {
            if ([[NSData dataWithContentsOfURL:RBServerListFileURL(name)] isEqualToData:data]) {
                RBServerListDelete(name);
            }
        }
    }
    NSMutableArray *list = [[self savedServers] mutableCopy];
    RBServerListRemoveAll(list, host, ports);
    RBServerListWriteSaved(list);
}

+ (BOOL)chooseServerWithHost:(NSString *)host ports:(NSString *)ports {
    NSData *data = [self descriptorForHost:host ports:ports];
    return data != nil && RBServerListWrite(RBServerListNextName, data);
}

+ (void)chooseBuiltInServer {
    NSData *data = RBServerListReadValid(RBServerListBuiltInURL());
    if (data == nil || !RBServerListWrite(RBServerListNextName, data)) {
        RBServerListDelete(RBServerListNextName);
    }
}

+ (nullable NSData *)startDescriptor {
    NSData *next = RBServerListReadValid(RBServerListFileURL(RBServerListNextName));
    RBServerListDelete(RBServerListNextName); // a pick is for one start; a sign-in makes it stick
    RBServerListRunning = next ?: RBServerListReadValid(RBServerListFileURL(RBServerListLastName));
    return RBServerListRunning;
}

+ (void)recordSignIn {
    if (RBServerListRunning != nil) {
        RBServerListWrite(RBServerListLastName, RBServerListRunning);
    } else {
        RBServerListDelete(RBServerListLastName);
    }
}

+ (BOOL)isCurrentServerWithHost:(NSString *)host ports:(NSString *)ports {
    NSData *data = [self descriptorForHost:host ports:ports];
    return data != nil && [RBServerListRunning isEqualToData:data];
}

+ (BOOL)currentServerAllowsGuest {
    NSData *data = [NSData dataWithContentsOfURL:RBServerListBundleURL(@"guest-hosts.json")];
    id hosts = data != nil ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSString *current = [self currentHost];
    return [hosts isKindOfClass:NSArray.class] && current != nil && [hosts containsObject:current];
}

+ (nullable NSString *)builtInHost {
    return [RBEndpoint endpointFromFileURL:RBServerListBuiltInURL() error:nil].host;
}

+ (nullable NSString *)currentHost {
    return [RBEndpoint endpointWithJSONData:RBServerListRunning error:nil].host ?: [self builtInHost];
}

+ (nullable NSString *)currentName {
    for (NSDictionary<NSString *, NSString *> *server in [self savedServers]) {
        if (server[@"name"].length > 0 && [self isCurrentServerWithHost:server[@"host"] ports:server[@"ports"]]) {
            return server[@"name"];
        }
    }
    return nil;
}

+ (nullable NSString *)defaultNameKeyForHost:(nullable NSString *)host {
    NSString *key = host.lowercaseString;
    if ([key isEqualToString:@"cherry.festivity.moe"]) {
        return @"server.name.festivity";
    }
    if ([key isEqualToString:@"168-110-12-27.sslip.io"]) {
        return @"server.name.naot";
    }
    return nil;
}

+ (nullable NSString *)fallbackName {
    NSData *last = RBServerListReadValid(RBServerListFileURL(RBServerListLastName));
    for (NSDictionary<NSString *, NSString *> *server in [self savedServers]) {
        if (last != nil && server[@"name"].length > 0 &&
            [[self descriptorForHost:server[@"host"] ports:server[@"ports"]] isEqualToData:last]) {
            return server[@"name"];
        }
    }
    return nil;
}

+ (nullable NSString *)fallbackHost {
    NSData *last = RBServerListReadValid(RBServerListFileURL(RBServerListLastName));
    return [RBEndpoint endpointWithJSONData:last error:nil].host ?: [self builtInHost];
}

@end
