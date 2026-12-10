package io.github.aedev.flow.data.search

import io.github.aedev.flow.innertube.YouTube
import io.github.aedev.flow.innertube.pages.search.SearchSuggestion
import javax.inject.Inject
import javax.inject.Singleton

/** The one source of typeahead suggestions for both the phone and the TV search surfaces. */
@Singleton
class SearchSuggestionsRepository
    @Inject
    constructor() {
        // Backspacing/retyping a prefix used to re-ask the suggest host every time; keep the last
        // few answers in memory (failures are never cached, so a retry still goes to network).
        private val cache =
            object : LinkedHashMap<String, List<SearchSuggestion>>(MAX_CACHE_ENTRIES, 0.75f, true) {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, List<SearchSuggestion>>): Boolean =
                    size > MAX_CACHE_ENTRIES
            }

        /** The rows for [query], or null when the request failed and the rows on screen should stay. */
        suspend fun suggestions(query: String): List<SearchSuggestion>? {
            val trimmed = query.trim()
            if (trimmed.length < MIN_QUERY_LENGTH) return emptyList()
            synchronized(cache) { cache[trimmed] }?.let { return it }
            val fetched =
                YouTube
                    .videoSearchSuggestions(trimmed)
                    .getOrNull()
                    ?.take(MAX_SUGGESTIONS) ?: return null
            synchronized(cache) { cache[trimmed] = fetched }
            return fetched
        }

        suspend fun warm() = YouTube.warmSearchSuggestions()

        private companion object {
            const val MIN_QUERY_LENGTH = 2
            const val MAX_SUGGESTIONS = 10
            const val MAX_CACHE_ENTRIES = 48
        }
    }
