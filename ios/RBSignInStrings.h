#ifndef RB_SIGN_IN_STRINGS_H
#define RB_SIGN_IN_STRINGS_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Text of the sign-in card and its server dialogs in the game's languages: en, zh-Hant, ja, ko, th (the order of
/// RBSignInLanguageCodes). The player's choice is kept in Application Support/raspberry/language.txt; until then the device's language is used.
FOUNDATION_EXPORT NSArray<NSString *> *RBSignInLanguageCodes(void);

/// The language's own name, e.g. "日本語".
FOUNDATION_EXPORT NSString *RBSignInLanguageName(NSString *code);

/// The current language code.
FOUNDATION_EXPORT NSString *RBSignInLanguage(void);

/// Keeps code as the player's language (ignored when not one of RBSignInLanguageCodes).
FOUNDATION_EXPORT void RBSignInSetLanguage(NSString *code);

/// The text for key in the current language (English when the key or language is missing, the key when unknown).
FOUNDATION_EXPORT NSString *RBSignInText(NSString *key);

/// RBSignInText(key) with its "%@" replaced by value.
FOUNDATION_EXPORT NSString *RBSignInTextWith(NSString *key, NSString *value);

/// The text for key in the given language, or nil when that language has none.
FOUNDATION_EXPORT NSString *_Nullable RBSignInTextForLanguage(NSString *key, NSString *code);

/// Every key, for tests.
FOUNDATION_EXPORT NSArray<NSString *> *RBSignInTextKeys(void);

NS_ASSUME_NONNULL_END

#endif
