#import "RBSignInStrings.h"

#include <stdio.h>

static int failures = 0;

#define CHECK(condition, label) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", label); \
        failures++; \
    } \
} while (0)

static NSUInteger Placeholders(NSString *text) {
    return [text componentsSeparatedByString:@"%@"].count - 1;
}

int main(void) {
    @autoreleasepool {
        NSArray<NSString *> *codes = RBSignInLanguageCodes();
        CHECK([codes isEqualToArray:(@[ @"en", @"zh-Hant", @"ja", @"ko", @"th" ])], "the game's five languages");
        for (NSString *key in RBSignInTextKeys()) {
            NSString *english = RBSignInTextForLanguage(key, @"en");
            for (NSString *code in codes) {
                NSString *text = RBSignInTextForLanguage(key, code);
                NSString *label = [NSString stringWithFormat:@"%@ in %@", key, code];
                CHECK(text.length > 0, label.UTF8String);
                CHECK(Placeholders(text) == Placeholders(english), label.UTF8String);
                CHECK([text rangeOfString:@"%"].location == NSNotFound || Placeholders(text) > 0, label.UTF8String);
            }
            CHECK(![RBSignInLanguageName(@"ja") isEqualToString:@"ja"], "language names");
        }
        CHECK([RBSignInTextForLanguage(@"server.row", @"ja") isEqualToString:@"サーバー：%@"], "lookup by language");
        CHECK(RBSignInTextForLanguage(@"no.such.key", @"en") == nil, "unknown key");
        CHECK([RBSignInText(@"no.such.key") isEqualToString:@"no.such.key"], "unknown key shows the key");
        CHECK([RBSignInTextWith(@"server.changed.message", @"a.example") rangeOfString:@"a.example"].location !=
                  NSNotFound,
              "value filled in");
    }
    if (failures != 0) {
        fprintf(stderr, "sign_in_strings_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("sign_in_strings_test: ok\n");
    return 0;
}
