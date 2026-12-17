# UniFFI's generated bindings and JNA find native symbols and callback
# interfaces by reflection and by name; R8 must not rename or drop them.
-keep class uniffi.** { *; }
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-dontwarn java.awt.**
