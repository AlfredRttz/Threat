package io.nekohasekai.sagernet.ui

import android.os.Bundle
import android.view.View
import androidx.preference.Preference
import androidx.preference.PreferenceFragmentCompat
import io.nekohasekai.sagernet.R
import io.nekohasekai.sagernet.database.DataStore
import io.nekohasekai.sagernet.ktx.FixedLinearLayoutManager
import io.nekohasekai.sagernet.ktx.confirmAction
import io.nekohasekai.sagernet.ktx.launchCustomTab
import io.nekohasekai.sagernet.ktx.triggerFullRestart

/**
 * The settings root: one entry per sub-screen (io.nekohasekai.sagernet.ui.settings and the backup page, opened by
 * [SettingsFragment]) and the reset action.
 */
class SettingsPreferenceFragment : PreferenceFragmentCompat() {

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        listView.layoutManager = FixedLinearLayoutManager(listView)
    }

    override fun onCreatePreferences(savedInstanceState: Bundle?, rootKey: String?) {
        preferenceManager.preferenceDataStore = DataStore.configurationStore
        addPreferencesFromResource(R.xml.global_preferences)

        findPreference<Preference>(KEY_CREATOR_PROJECT)?.setOnPreferenceClickListener {
            requireContext().launchCustomTab(PROJECT_URL)
            true
        }
        findPreference<Preference>(KEY_CREATOR_GITHUB)?.setOnPreferenceClickListener {
            requireContext().launchCustomTab(GITHUB_URL)
            true
        }

        findPreference<Preference>(KEY_RESET_SETTINGS)!!.setOnPreferenceClickListener {
            requireContext().confirmAction(
                getString(R.string.confirm_reset_settings),
                getString(R.string.reset_settings_message),
                R.string.confirm_restore,
            ) {
                DataStore.configurationStore.reset()
                triggerFullRestart(requireContext())
            }
            true
        }
    }

    private companion object {
        const val KEY_RESET_SETTINGS = "resetSettings"
        const val KEY_CREATOR_PROJECT = "creatorProject"
        const val KEY_CREATOR_GITHUB = "creatorGithub"
        const val PROJECT_URL = "https://github.com/AlfredRttz/Threat"
        const val GITHUB_URL = "https://github.com/AlfredRttz"
    }
}
