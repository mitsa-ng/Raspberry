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

int main(void) {
    @autoreleasepool {
        NSString *suite = [NSString stringWithFormat:@"raspberry.server-list-test.%d", getpid()];
        NSUserDefaults *defaults = [[NSUserDefaults alloc] initWithSuiteName:suite];
        NSURL *dir = [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
        dir = [dir URLByAppendingPathComponent:suite isDirectory:YES];
        NSURL *override = [dir URLByAppendingPathComponent:@"endpoint-override.json" isDirectory:NO];
        RBServerListSetTestingStorage(defaults, override);

        CHECK([RBServerList saveServerWithHost:@"a.example.com" ports:@""], "save a");
        CHECK([RBServerList saveServerWithHost:@"b.example.com" ports:@"443=8443"], "save b");
        CHECK([RBServerList saveServerWithHost:@"c.example.com" ports:@""], "save c");
        CHECK(![RBServerList saveServerWithHost:@"d.example.com" ports:@"22=2222"], "reject unknown client port");

        // Edit keeps the place in the list.
        CHECK([RBServerList replaceServerWithHost:@"b.example.com" ports:@"443=8443"
                                         withHost:@" b2.example.com " ports:@""], "edit b");
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com", @"b2.example.com", @"c.example.com" ])], "edit in place");
        CHECK(![RBServerList replaceServerWithHost:@"b.example.com" ports:@"443=8443"
                                          withHost:@"x.example.com" ports:@""], "edit of an unsaved server fails");
        CHECK(![RBServerList replaceServerWithHost:@"a.example.com" ports:@""
                                          withHost:@"a.example.com" ports:@"443=0"], "edit to an invalid server fails");
        CHECK([Hosts() isEqualToArray:(@[ @"a.example.com", @"b2.example.com", @"c.example.com" ])],
              "failed edits change nothing");

        // Editing into a server already in the list leaves one copy.
        CHECK([RBServerList replaceServerWithHost:@"c.example.com" ports:@""
                                         withHost:@"a.example.com" ports:@""], "edit c into a");
        CHECK([Hosts() isEqualToArray:(@[ @"b2.example.com", @"a.example.com" ])], "no duplicate after edit");

        // Editing the chosen server rewrites the override; others leave it alone.
        CHECK([RBServerList chooseServerWithHost:@"a.example.com" ports:@""], "choose a");
        CHECK([RBServerList isChosenServerWithHost:@"a.example.com" ports:@""], "a is chosen");
        CHECK(![RBServerList isChosenServerWithHost:@"b2.example.com" ports:@""], "b2 is not chosen");
        CHECK([RBServerList replaceServerWithHost:@"b2.example.com" ports:@""
                                         withHost:@"b3.example.com" ports:@""], "edit b2");
        CHECK([[RBServerList currentHost] isEqualToString:@"a.example.com"], "editing another server keeps the choice");
        CHECK([RBServerList replaceServerWithHost:@"a.example.com" ports:@""
                                         withHost:@"a2.example.com" ports:@"80=8080"], "edit chosen a");
        CHECK([RBServerList isChosenServerWithHost:@"a2.example.com" ports:@"80=8080"], "override follows the edit");
        CHECK([[RBServerList currentHost] isEqualToString:@"a2.example.com"], "current host follows the edit");

        // Removing another server keeps the override; removing the chosen one drops it.
        [RBServerList removeServerWithHost:@"b3.example.com" ports:@""];
        CHECK([Hosts() isEqualToArray:(@[ @"a2.example.com" ])], "remove b3");
        CHECK([NSFileManager.defaultManager fileExistsAtPath:override.path], "override kept");
        [RBServerList removeServerWithHost:@"a2.example.com" ports:@"80=8080"];
        CHECK([RBServerList savedServers].count == 0, "remove a2");
        CHECK(![NSFileManager.defaultManager fileExistsAtPath:override.path], "override removed with the chosen server");

        [defaults removePersistentDomainForName:suite];
        [NSFileManager.defaultManager removeItemAtURL:dir error:nil];
    }
    if (failures != 0) {
        fprintf(stderr, "server_list_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("server_list_test: ok\n");
    return 0;
}
