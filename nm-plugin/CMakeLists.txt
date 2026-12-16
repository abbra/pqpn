cmake_minimum_required(VERSION 3.20)
project(nm-pqpn-plugin C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON) # GNU extensions for dladdr / RTLD_DEFAULT

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)

option(PQPN_BUILD_EDITORS "Build GTK4/GTK3 NetworkManager editor modules" ON)
option(PQPN_BUILD_GTK4 "Build GTK4 NetworkManager editor module when gtk4 is present" ON)
option(PQPN_BUILD_GTK3 "Build GTK3 NetworkManager editor module when gtk+-3.0 is present" ON)

pkg_check_modules(LIBNM REQUIRED IMPORTED_TARGET libnm)
if(PQPN_BUILD_EDITORS)
    if(PQPN_BUILD_GTK4)
        pkg_check_modules(GTK4 IMPORTED_TARGET gtk4)
    endif()
    if(PQPN_BUILD_GTK3)
        pkg_check_modules(GTK3 IMPORTED_TARGET gtk+-3.0)
    endif()
    if(NOT GTK4_FOUND AND NOT GTK3_FOUND)
        message(FATAL_ERROR "Neither gtk4 nor gtk+-3.0 development files were found. Install gtk4-devel (and optionally gtk3-devel), or pass -DPQPN_BUILD_EDITORS=OFF.")
    endif()
endif()

set(NM_PLUGIN_DIR "${CMAKE_INSTALL_LIBDIR}/NetworkManager" CACHE PATH "NetworkManager plugin install directory")

# 1. Core libnm plugin module (no GTK linkage; dispatches to GTK4 or GTK3 editor at runtime)
add_library(nm-vpn-plugin-pqpn MODULE
    nm-pqpn-editor-plugin.c
)
set_target_properties(nm-vpn-plugin-pqpn PROPERTIES
    PREFIX "lib"
    C_VISIBILITY_PRESET hidden
)
target_link_libraries(nm-vpn-plugin-pqpn PRIVATE PkgConfig::LIBNM ${CMAKE_DL_LIBS})
target_compile_options(nm-vpn-plugin-pqpn PRIVATE -Wall -Wextra -Wno-unused-parameter)
install(TARGETS nm-vpn-plugin-pqpn LIBRARY DESTINATION "${NM_PLUGIN_DIR}")

# 2. GTK4 editor module (GNOME Control Center)
if(GTK4_FOUND)
    add_library(nm-gtk4-vpn-plugin-pqpn-editor MODULE
        nm-pqpn-editor.c
    )
    set_target_properties(nm-gtk4-vpn-plugin-pqpn-editor PROPERTIES
        PREFIX "lib"
        C_VISIBILITY_PRESET hidden
    )
    target_compile_definitions(nm-gtk4-vpn-plugin-pqpn-editor PRIVATE PQPN_GTK4=1)
    target_link_libraries(nm-gtk4-vpn-plugin-pqpn-editor PRIVATE PkgConfig::LIBNM PkgConfig::GTK4)
    target_compile_options(nm-gtk4-vpn-plugin-pqpn-editor PRIVATE -Wall -Wextra -Wno-unused-parameter)
    install(TARGETS nm-gtk4-vpn-plugin-pqpn-editor LIBRARY DESTINATION "${NM_PLUGIN_DIR}")
endif()

# 3. GTK3 editor module (nm-connection-editor / XFCE / MATE)
if(GTK3_FOUND)
    add_library(nm-gtk3-vpn-plugin-pqpn-editor MODULE
        nm-pqpn-editor.c
    )
    set_target_properties(nm-gtk3-vpn-plugin-pqpn-editor PROPERTIES
        PREFIX "lib"
        C_VISIBILITY_PRESET hidden
    )
    target_link_libraries(nm-gtk3-vpn-plugin-pqpn-editor PRIVATE PkgConfig::LIBNM PkgConfig::GTK3)
    target_compile_options(nm-gtk3-vpn-plugin-pqpn-editor PRIVATE -Wall -Wextra -Wno-unused-parameter)
    install(TARGETS nm-gtk3-vpn-plugin-pqpn-editor LIBRARY DESTINATION "${NM_PLUGIN_DIR}")
endif()
