THEOS := $(HOME)/theos
TARGET := iphone:clang:latest:14.0
ARCHS = arm64 arm64e
include $(THEOS)/makefiles/common.mk

TWEAK_NAME = WARailOneBypass
WARailOneBypass_FILES = WARailOneBypass.xm
WARailOneBypass_FRAMEWORKS = Foundation UIKit
WARailOneBypass_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
