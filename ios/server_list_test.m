#import "RBServerList.h"

#include <stdio.h>

static int failures = 0;

#define CHECK(condition, label) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", label); \
        failures++; \
    } \
} while (0)

static NSArray *Hosts(void) {
    return [[RBServerList savedServers] valueForKey:@"host"];
}

static NSURL *Dir;

static BOOL Exists(NSString *name) {
    return [NSFileManager.defaultManager fileExistsAtPath:[Dir URLByAppendingPathComponent:name].path];
}

// A new start of the app: forget this run and read the files again.
static NSString *Start(NSURL *builtIn) {
    RBServerListSetTestingStorage(Dir, builtIn);
    [RBServerList startDescriptor];
    return [RBServerList currentHost];
}

int main(void) {
    @autoreleasepool {
        NSString *suite = [NSString stringWithFormat:@"raspberry.server-list-test.%d", getpid()];
        NSURL *root = [[NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES]
            URLByAppendingPathComponent:suite isDirectory:YES];
        Dir = [root URLByAppendingPathComponent:@"raspberry" isDirectory:YES];
        NSURL *builtIn = [root URLByAppendingPathComponent:@"endpoint.json" isDirectory:NO];
        [NSFileManager.defaultManager createDirectoryAtURL:root withIntermediateDirectories:YES attributes:nil error:nil];
        [[RBServerList descriptorForHost:@"ipa.example.com" ports:@""] writeToURL:builtIn atomically:YES];

        CHECK([Start(builtIn) isEqualToString:@"ipa.example.com"], "first start uses the IPA's server");
        NSURL *presets = [root URLByAppendingPathComponent:@"servers.json"];
        [@"[{\"host\":\"preset.example.com\",\"ports\":\"\"}]" writeToURL:presets atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CHECK([Hosts() isEqualToArray:(@[ @"preset.example.com" ])], "presets until the player has a list");
        [@"[\"ipa.example.com\"]" writeToURL:[root URLByAppendingPathComponent:@"guest-hosts.json"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CHECK([RBServerList currentServerAllowsGuest], "guest on a listed host");
        [RBServerList removeServerWithHost:@"preset.example.com" ports:@""];
        CHECK([RBServerList savedServers].count == 0, "a removed preset stays removed");
        [NSFileManager.defaultManager removeItemAtURL:[Dir URLByAppendingPathComponent:@"servers.json"] error:nil];
        [NSFileManager.defaultManager removeItemAtURL:presets error:nil];
        CHECK([RBServerList saveServerWithHost:@"a.example.com" ports:@"" name:@""], "save a");
        CHECK([RBServerList saveServerWithHost:@"b.example.com" ports:@"443=8443" name:@""], "save b");
        CHECK([RBServerList saveServerWithHost:@"c.example.com" ports:@"" name:@""], "save c");
        CHECK(Exists(@"servers.json"), "the list is a file");
        CHECK(![RBServerList saveServerWithHost:@"d.example.com" ports:@"22=2222" name:@""], "reject unknown client port");

        // A pick is for one start; a sign-in makes it the server later starts use.
        CHECK([RBServerList chooseServerWithHost:@"a.example.com" ports:@""], "pick a");
        CHECK([Start(builtIn) isEqualToString:@"a.example.com"], "next start uses the pick");
        CHECK([RBServerList isCurrentServerWithHost:@"a.example.com" ports:@""], "a is current");
        CHECK([Start(builtIn) isEqualToString:@"ipa.example.com"], "no sign-in: the pick is not kept");
        CHECK([RBServerList chooseServerWithHost:@"a.example.com" ports:@""], "pick a again");
        Start(builtIn);
        [RBServerList recordSignIn];
        CHECK([Start(builtIn) isEqualToString:@"a.example.com"], "after a sign-in, starts use a");
        CHECK([RBServerList chooseServerWithHost:@"c.example.com" ports:@""], "pick c");
        CHECK([Start(builtIn) isEqualToString:@"c.example.com"], "start on c");
        CHECK([Start(builtIn) isEqualToString:@"a.example.com"], "no sign-in on c: back to the last signed-in a");

        // Edit keeps the place in the list; failed edits change nothing.
        CHECK([RBServerList replaceServerWithHost:@"b.example.com" ports:@"443=8443"
                                         withHost:@" b2.example.com " ports:@"" name:@""], "edit b");
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com", @"b2.example.com", @"c.example.com" ])], "edit in place");
        CHECK(![RBServerList replaceServerWithHost:@"b.example.com" ports:@"443=8443"
                                          withHost:@"x.example.com" ports:@"" name:@""], "edit of an unsaved server fails");
        CHECK(![RBServerList replaceServerWithHost:@"c.example.com" ports:@""
                                          withHost:@"c.example.com" ports:@"443=0" name:@""], "edit to an invalid server fails");
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com", @"b2.example.com", @"c.example.com" ])],
              "failed edits change nothing");
        CHECK(!Exists(@"endpoint-next.json"), "editing another server picks nothing");

        // Editing into a server already in the list leaves one copy.
        CHECK([RBServerList replaceServerWithHost:@"c.example.com" ports:@""
                                         withHost:@"b2.example.com" ports:@"" name:@""], "edit c into b2");
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com", @"b2.example.com" ])], "no duplicate after edit");

        // Editing the current (and last signed-in) server: the next start and the record follow it.
        CHECK([RBServerList replaceServerWithHost:@"a.example.com" ports:@""
                                         withHost:@"a2.example.com" ports:@"80=8080" name:@""], "edit current a");
        CHECK([Start(builtIn) isEqualToString:@"a2.example.com"], "start follows the edit");
        CHECK([Start(builtIn) isEqualToString:@"a2.example.com"], "the sign-in record follows the edit");

        // Removing another server keeps the record; removing the last signed-in one drops it.
        [RBServerList removeServerWithHost:@"b2.example.com" ports:@""];
        CHECK([Hosts() isEqualToArray:(@[ @"a2.example.com" ])], "remove b2");
        CHECK(Exists(@"endpoint-last.json"), "record kept");
        CHECK([[RBServerList fallbackHost] isEqualToString:@"a2.example.com"], "fallback is the last signed-in");
        [RBServerList removeServerWithHost:@"a2.example.com" ports:@"80=8080"];
        CHECK([RBServerList savedServers].count == 0, "remove a2");
        CHECK(!Exists(@"endpoint-last.json"), "record removed with its server");
        CHECK([[RBServerList fallbackHost] isEqualToString:@"ipa.example.com"], "nothing left: the IPA's");

        // Picking the IPA's server, then signing in there, records it.
        CHECK([RBServerList saveServerWithHost:@"a.example.com" ports:@"" name:@""], "save a again");
        CHECK([RBServerList chooseServerWithHost:@"a.example.com" ports:@""], "pick a");
        Start(builtIn);
        [RBServerList recordSignIn];
        [RBServerList chooseBuiltInServer];
        CHECK([Start(builtIn) isEqualToString:@"ipa.example.com"], "start on the IPA's pick");
        [RBServerList recordSignIn];
        CHECK([Start(builtIn) isEqualToString:@"ipa.example.com"], "IPA's server recorded");

        // Names: kept per entry, trimmed; a server is matched by host and ports whatever its name.
        CHECK([RBServerList saveServerWithHost:@"n.example.com" ports:@"" name:@" My server "], "save with a name");
        CHECK([[RBServerList savedServers].lastObject[@"name"] isEqualToString:@"My server"], "name saved, trimmed");
        CHECK([RBServerList replaceServerWithHost:@"n.example.com" ports:@""
                                         withHost:@"n.example.com" ports:@"" name:@"Renamed"], "rename");
        CHECK([[RBServerList savedServers].lastObject[@"name"] isEqualToString:@"Renamed"], "renamed");
        CHECK([RBServerList saveServerWithHost:@"n.example.com" ports:@"" name:@""], "save again without a name");
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com", @"n.example.com" ])], "one copy whatever the name");
        CHECK([RBServerList replaceServerWithHost:@"n.example.com" ports:@""
                                         withHost:@"n.example.com" ports:@"" name:@"Named"], "name it");
        CHECK([RBServerList chooseServerWithHost:@"n.example.com" ports:@""], "pick named");
        Start(builtIn);
        CHECK([[RBServerList currentName] isEqualToString:@"Named"], "current server's name");
        [RBServerList recordSignIn];
        CHECK([[RBServerList fallbackName] isEqualToString:@"Named"], "last signed-in server's name");
        [RBServerList removeServerWithHost:@"n.example.com" ports:@""];
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com" ])], "remove a named server");
        CHECK([RBServerList currentName] == nil, "no name once removed");
        CHECK([[RBServerList defaultNameKeyForHost:@"cherry.festivity.moe"] isEqualToString:@"server.name.festivity"],
              "festivity default name");
        CHECK([[RBServerList defaultNameKeyForHost:@"168-110-12-27.sslip.io"] isEqualToString:@"server.name.naot"],
              "naot default name");
        CHECK([RBServerList defaultNameKeyForHost:@"a.example.com"] == nil, "no default name");

        [NSFileManager.defaultManager removeItemAtURL:root error:nil];
    }
    if (failures != 0) {
        fprintf(stderr, "server_list_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("server_list_test: ok\n");
    return 0;
}
