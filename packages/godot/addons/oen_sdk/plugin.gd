@tool
extends EditorPlugin

const AUTOLOAD := "OenSDK"
const BUILDER_SETTING := "oen_sdk/builder_id"


func _enable_plugin() -> void:
	add_autoload_singleton(AUTOLOAD, "res://addons/oen_sdk/OenSDK.gd")


func _disable_plugin() -> void:
	remove_autoload_singleton(AUTOLOAD)


# Project > Project Settings > Oen Sdk > Builder ID. Public, so it may be saved with the project. The API key has no setting.
func _enter_tree() -> void:
	if not ProjectSettings.has_setting(BUILDER_SETTING):
		ProjectSettings.set_setting(BUILDER_SETTING, "")
	ProjectSettings.set_initial_value(BUILDER_SETTING, "")
	ProjectSettings.set_as_basic(BUILDER_SETTING, true)
