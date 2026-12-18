THEOS := $(HOME)/theos
TARGET := iphone:clang:latest:14.0
ARCHS = arm64 arm64e
include $(THEOS)/makefiles/common.mk

TWEAK_NAME = RailOneCompat
RailOneCompat_FILES = RailOneCompat.xm
RailOneCompat_FRAMEWORKS = Foundation UIKit
RailOneCompat_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
