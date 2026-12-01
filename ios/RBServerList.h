#ifndef RB_SERVER_LIST_H
#define RB_SERVER_LIST_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The player's server list. The IPA's raspberry/endpoint.json is the default server; a player may add
/// servers (kept in NSUserDefaults) and choose one, which is written as an endpoint descriptor to
/// Application Support/raspberry/endpoint-override.json. The runtime reads the override first at the next start (the
/// socket routing is set up once, at start), so a switch asks for a restart.
@interface RBServerList : NSObject

/// The saved servers, in order: dictionaries with "host" and "ports" (a port map such as "443=8443,80=8080", or "").
+ (NSArray<NSDictionary<NSString *, NSString *> *> *)savedServers;

/// The descriptor JSON for host and an optional port map ("<client>=<server>,…", client ports 80, 443, 10000, 10123;
/// unlisted ports map to themselves), or nil when the result is not a valid endpoint.
+ (nullable NSData *)descriptorForHost:(NSString *)host ports:(NSString *)ports;

/// Adds (or moves to the end) a server after checking it builds a valid endpoint. Returns NO for an invalid one.
+ (BOOL)saveServerWithHost:(NSString *)host ports:(NSString *)ports;

/// Writes the override for host/ports (the next start connects there). Returns NO when invalid or unwritable.
+ (BOOL)chooseServerWithHost:(NSString *)host ports:(NSString *)ports;

/// Removes the override: the next start uses the IPA's default server.
+ (void)chooseDefaultServer;

/// The host the app connects to now: the override's, else the IPA's raspberry/endpoint.json, else nil.
+ (nullable NSString *)currentHost;

/// The IPA's default host (raspberry/endpoint.json), or nil.
+ (nullable NSString *)defaultHost;

/// The override file's URL (in this app's Application Support/raspberry), or nil when unavailable.
+ (nullable NSURL *)overrideFileURL;

@end

NS_ASSUME_NONNULL_END

#endif
