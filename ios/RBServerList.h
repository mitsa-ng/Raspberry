#ifndef RB_SERVER_LIST_H
#define RB_SERVER_LIST_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The player's server list. Players add servers (Application Support/raspberry/servers.json) and pick one; the pick is used by the next
/// start only (Application Support/raspberry/endpoint-next.json). A sign-in records the server it was made on
/// (endpoint-last.json), and later starts connect there. The IPA's raspberry/endpoint.json is used only until the
/// first sign-in. The socket routing is set up once, at start, so a switch asks for a restart.
@interface RBServerList : NSObject

/// The saved servers, in order: dictionaries with "host", "ports" (a port map such as "443=8443,80=8080", or "") and
/// "name" (the player's name for it, or "").
+ (NSArray<NSDictionary<NSString *, NSString *> *> *)savedServers;

/// The descriptor JSON for host and an optional port map ("<client>=<server>,…", client ports 80, 443, 10000, 10123;
/// unlisted ports map to themselves), or nil when the result is not a valid endpoint.
+ (nullable NSData *)descriptorForHost:(NSString *)host ports:(NSString *)ports;

/// Adds (or moves to the end) a server after checking it builds a valid endpoint. Returns NO for an invalid one.
+ (BOOL)saveServerWithHost:(NSString *)host ports:(NSString *)ports name:(NSString *)name;

/// Replaces the saved server oldHost/oldPorts with host/ports, in the same place. Returns NO when the new one is
/// invalid or the old one is not saved. When the old one is the current server, the next start uses the new one; when
/// it is the last signed-in server, that record follows the edit.
+ (BOOL)replaceServerWithHost:(NSString *)oldHost
                        ports:(NSString *)oldPorts
                     withHost:(NSString *)host
                        ports:(NSString *)ports
                         name:(NSString *)name;

/// Removes a saved server, with any pick or sign-in record of it, so the next start uses the last signed-in server
/// that is left (or the IPA's).
+ (void)removeServerWithHost:(NSString *)host ports:(NSString *)ports;

/// Picks host/ports for the next start. Returns NO when invalid or unwritable.
+ (BOOL)chooseServerWithHost:(NSString *)host ports:(NSString *)ports;

/// Picks the IPA's server for the next start.
+ (void)chooseBuiltInServer;

/// Called once by the runtime at start: the descriptor to connect to (the pick, which is used up, else the last
/// signed-in server), or nil for the IPA's.
+ (nullable NSData *)startDescriptor;

/// Records the server this run connected to as the last signed-in one.
+ (void)recordSignIn;

/// YES when this run is connected to host/ports.
+ (BOOL)isCurrentServerWithHost:(NSString *)host ports:(NSString *)ports;

/// The host this run is connected to.
+ (nullable NSString *)currentHost;

/// The player's name for the saved server this run is connected to, or nil.
+ (nullable NSString *)currentName;

/// naot-client: the RBSignInText key of the default name of a known host (the Festivity and Naot servers), or nil.
+ (nullable NSString *)defaultNameKeyForHost:(nullable NSString *)host;

/// The host the next start connects to when nothing is picked: the last signed-in server's, else the IPA's.
+ (nullable NSString *)fallbackHost;

/// The player's name for the last signed-in server, or nil.
+ (nullable NSString *)fallbackName;

/// naot-client: YES when the IPA's raspberry/guest-hosts.json (a JSON array of hosts) lists the current host: only
/// those Cherry servers have guest sign-in.
+ (BOOL)currentServerAllowsGuest;

/// The IPA's host (raspberry/endpoint.json), or nil.
+ (nullable NSString *)builtInHost;

@end

#if RB_SERVER_LIST_TESTING
/// Host tests: keep the files in the given directory, and forget this run's start descriptor.
FOUNDATION_EXPORT void RBServerListSetTestingStorage(NSURL *directory, NSURL *_Nullable builtInURL);
#endif

NS_ASSUME_NONNULL_END

#endif
