// AppleX360 guest entry — original code. NXNative-style startup is the
// Swift guest shell; this native entry exists so generated code + runtime
// link honestly in private CI. Boot wiring proven at M2, not claimed now.
#import <UIKit/UIKit.h>
#include <cstdio>
int main(int argc, char** argv) {
    std::fprintf(stderr, "AppleX360 guest: playable:false until M2 device boot\n");
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, nil); }
}
