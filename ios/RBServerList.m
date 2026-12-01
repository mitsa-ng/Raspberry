#import "RBServerList.h"

#import "RBEndpoint.h"

static NSString *const RBServerListDefaultsKey = @"org.raspberry.servers";
static NSString *const RBServerListOverrideName = @"endpoint-override.json";

@implementation RBServerList

+ (NSArray<NSDictionary<NSString *, NSString *> *> *)savedServers {
    NSArray *raw = [NSUserDefaults.standardUserDefaults arrayForKey:RBServerListDefaultsKey];
    NSMutableArray *out = [NSMutableArray array];
    for (id item in raw) {
        if (![item isKindOfClass:NSDictionary.class]) {
            continue;
        }
        NSString *host = item[@"host"];
        NSString *ports = item[@"ports"];
        if ([host isKindOfClass:NSString.class] && host.length > 0) {
            [out addObject:@{@"host" : host, @"ports" : [ports isKindOfClass:NSString.class] ? ports : @""}];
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

+ (BOOL)saveServerWithHost:(NSString *)host ports:(NSString *)ports {
    if ([self descriptorForHost:host ports:ports] == nil) {
        return NO;
    }
    NSString *h = [host stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *p = [ports stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSMutableArray *list = [[self savedServers] mutableCopy];
    [list filterUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(NSDictionary *s, NSDictionary *bindings) {
              (void)bindings;
              return !([s[@"host"] isEqualToString:h] && [s[@"ports"] isEqualToString:p]);
          }]];
    [list addObject:@{@"host" : h, @"ports" : p}];
    [NSUserDefaults.standardUserDefaults setObject:list forKey:RBServerListDefaultsKey];
    return YES;
}

+ (nullable NSURL *)overrideFileURL {
    NSURL *support = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                          inDomains:NSUserDomainMask]
                         .firstObject;
    if (support == nil) {
        return nil;
    }
    return [[support URLByAppendingPathComponent:@"raspberry" isDirectory:YES]
        URLByAppendingPathComponent:RBServerListOverrideName
                        isDirectory:NO];
}

+ (BOOL)chooseServerWithHost:(NSString *)host ports:(NSString *)ports {
    NSData *data = [self descriptorForHost:host ports:ports];
    NSURL *url = [self overrideFileURL];
    if (data == nil || url == nil) {
        return NO;
    }
    NSError *error = nil;
    if (![NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent
                                withIntermediateDirectories:YES
                                                 attributes:nil
                                                      error:&error]) {
        return NO;
    }
    return [data writeToURL:url options:NSDataWritingAtomic | NSDataWritingFileProtectionNone error:&error];
}

+ (nullable NSString *)defaultHost {
    NSURL *resourceURL = NSBundle.mainBundle.resourceURL;
    NSURL *url = [[resourceURL URLByAppendingPathComponent:@"raspberry" isDirectory:YES]
        URLByAppendingPathComponent:@"endpoint.json"
                        isDirectory:NO];
    return [RBEndpoint endpointFromFileURL:url error:nil].host;
}

+ (nullable NSString *)currentHost {
    NSString *chosen = [RBEndpoint endpointFromFileURL:[self overrideFileURL] error:nil].host;
    return chosen ?: [self defaultHost];
}

+ (void)chooseDefaultServer {
    NSURL *url = [self overrideFileURL];
    if (url != nil) {
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
    }
}

@end
