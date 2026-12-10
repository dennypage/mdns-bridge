
//
// Copyright (c) 2024-2026, Denny Page
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
// TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//


#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "common.h"


// Token used to indicate an ALL list (same as an empty list)
#define ALL_TOKEN          "<all>"

// Token used to indicate an query or resource only filters
#define Q_ONLY_TOKEN       "<q-only>"
#define R_ONLY_TOKEN       "<r-only>"



// The global filter list
filter_list_t *                 global_filter_list = NULL;

// Cached filter lists
static filter_list_t **         filter_list_cache = NULL;
static unsigned int             filter_list_cache_allocated = 0;
static unsigned int             filter_list_cache_count = 0;



//
// Sort a list array and remove duplicates
//
static int qsort_strcmp(
    const void *                p1,
    const void *                p2)
{
    return strcmp(*(const char **) p1, *(const char **) p2);
}

static unsigned int qsort_list(
    char **                     list,
    unsigned int                count)
{
    unsigned int                index;

    if (count == 0)
    {
        return 0;
    }

    // Sort the list
    qsort(list, count, sizeof(list[0]), qsort_strcmp);

    // Remove duplicates
    for (index = 1; index < count; index++)
    {
        if (strcmp(list[index - 1], list[index]) == 0)
        {
            if (index < count - 1)
            {
                memmove(list + index, list + index + 1, sizeof(list[0]) * (count - index - 1));
                index--;
            }
            count--;
        }
    }

    return count;
}


//
// Compare two filter lists for equality
//
static int filter_list_compare(
   const filter_list_t *        l1,
   const filter_list_t *        l2)
{
    // Compare the type and count of each list
    if (l1->type[QUERY_SECTION] != l2->type[QUERY_SECTION] || l1->count[QUERY_SECTION] != l2->count[QUERY_SECTION])
    {
        return 1;
    }
    if (l1->type[RESOURCE_SECTION] != l2->type[RESOURCE_SECTION] || l1->count[RESOURCE_SECTION] != l2->count[RESOURCE_SECTION])
    {
        return 1;
    }

    // Compare the names in the query section
    if (l1->count[QUERY_SECTION])
    {
        for (unsigned int index = 0; index < l1->count[QUERY_SECTION]; index++)
        {
            if (l1->names[QUERY_SECTION][index]->length != l2->names[QUERY_SECTION][index]->length)
            {
                return 1;
            }

            if (memcmp (l1->names[QUERY_SECTION][index]->labels, l2->names[QUERY_SECTION][index]->labels, l1->names[QUERY_SECTION][index]->length))
            {
                return 1;
            }
        }
    }

    // Compare the names in the resource section
    if (l1->count[RESOURCE_SECTION])
    {
        for (unsigned int index = 0; index < l1->count[RESOURCE_SECTION]; index++)
        {
            if (l1->names[RESOURCE_SECTION][index]->length != l2->names[RESOURCE_SECTION][index]->length)
            {
                return 1;
            }

            if (memcmp (l1->names[RESOURCE_SECTION][index]->labels, l2->names[RESOURCE_SECTION][index]->labels, l1->names[RESOURCE_SECTION][index]->length))
            {
                return 1;
            }
        }
    }

    return 0;
}


//
// Create a filter list
//
static filter_list_t * filter_list_create(
    const filter_type_t         q_type,
    unsigned int                q_count,
    char **                     q_list,
    const filter_type_t         r_type,
    unsigned int                r_count,
    char **                     r_list)
{
    filter_list_t *             filter_list;
    unsigned int                cache_index;
    unsigned int                index;

    // Allocate the filter list
    filter_list = calloc(1, sizeof(filter_list_t));
    if (filter_list == NULL)
    {
        fatal("Cannot allocate memory: %s\n", strerror(errno));
    }

    // An ALL token list is equivalent to an empty list
    if (q_count == 1 && strcmp(q_list[0], ALL_TOKEN) == 0)
    {
        q_count = 0;
        q_list = NULL;
    }
    if (r_count == 1 && strcmp(r_list[0], ALL_TOKEN) == 0)
    {
        r_count = 0;
        r_list = NULL;
    }

    // Set the query filter
    filter_list->type[QUERY_SECTION] = q_type;
    if (q_count)
    {
        // Sort the array and remove duplicates
        q_count = qsort_list(q_list, q_count);

        // Allocate the name list
        filter_list->names[QUERY_SECTION] = calloc(q_count, sizeof(dns_match_name_t *));
        if (filter_list->names[QUERY_SECTION] == NULL)
        {
            fatal("Cannot allocate memory: %s\n", strerror(errno));
        }

        // Save the filter names
        for (index = 0; index < q_count; index++)
        {
            // NB: dns_save_name calls fatal() on any error
            filter_list->names[QUERY_SECTION][index] = dns_save_match_name(q_list[index]);
        }
    }
    filter_list->count[QUERY_SECTION] = q_count;

    // Set the resource filter
    filter_list->type[RESOURCE_SECTION] = r_type;
    if (r_count)
    {
        if (r_count == q_count && r_list == q_list)
        {
            // If the resource array is the same as the query array, use the existing array
            filter_list->names[RESOURCE_SECTION] = filter_list->names[QUERY_SECTION];
        }
        else
        {

            // Sort the array and remove duplicates
            r_count = qsort_list(r_list, r_count);

            // Allocate the name list
            filter_list->names[RESOURCE_SECTION] = calloc(r_count, sizeof(dns_match_name_t *));
            if (filter_list->names[RESOURCE_SECTION] == NULL)
            {
                fatal("Cannot allocate memory: %s\n", strerror(errno));
            }

            // Save the filter names
            for (index = 0; index < r_count; index++)
            {
                // NB: dns_save_name calls fatal() on any error
                filter_list->names[RESOURCE_SECTION][index] = dns_save_match_name(r_list[index]);
            }
        }
    }
    filter_list->count[RESOURCE_SECTION] = r_count;

    // If the new filter list is a duplicate, use the previously cached filter
    for (cache_index = 0; cache_index < filter_list_cache_count; cache_index++)
    {
        if (filter_list_compare(filter_list, filter_list_cache[cache_index]) == 0)
        {
            // Destroy the new filter
            if (filter_list->count[QUERY_SECTION])
            {
                for (index = 0; index < filter_list->count[QUERY_SECTION]; index++)
                {
                    free((void *) filter_list->names[QUERY_SECTION][index]);
                }

                free(filter_list->names[QUERY_SECTION]);
            }
            if (filter_list->count[RESOURCE_SECTION] && filter_list->names[RESOURCE_SECTION] != filter_list->names[QUERY_SECTION])
            {
                for (index = 0; index < filter_list->count[RESOURCE_SECTION]; index++)
                {
                    free((void *) filter_list->names[RESOURCE_SECTION][index]);
                }

                free(filter_list->names[RESOURCE_SECTION]);
            }
            free(filter_list);

            // Return the previously cached filter
            return filter_list_cache[cache_index];
        }
    }

    // Do we need to (re)allocate the filter list cache?
    if (filter_list_cache_count >= filter_list_cache_allocated)
    {
        filter_list_cache_allocated += 8;

        filter_list_cache = realloc(filter_list_cache, filter_list_cache_allocated * sizeof(filter_list_t *));
        if (filter_list_cache == NULL)
        {
            fatal("Cannot allocate memory: %s\n", strerror(errno));
        }
    }

    // Cache the new filter list and return
    filter_list_cache[filter_list_cache_count] = filter_list;
    filter_list_cache_count += 1;
    return filter_list;
}


//
// Set the global filter list
//
void _set_global_filter_list(
    const filter_type_t         q_type,
    unsigned int                q_count,
    char **                     q_list,
    const filter_type_t         r_type,
    unsigned int                r_count,
    char **                     r_list)
{
    // Create the list
    global_filter_list = filter_list_create(q_type, q_count, q_list, r_type, r_count, r_list);

    // Check that the global filter list does not deny all of either section type,
    // which would prevent any mDNS messages from being processed.
    if (global_filter_list->type[QUERY_SECTION] == DENY && global_filter_list->count[QUERY_SECTION] == 0)
    {
        fatal("The global filter cannot deny all queries\n");
    }
    if (global_filter_list->type[RESOURCE_SECTION] == DENY && global_filter_list->count[RESOURCE_SECTION] == 0)
    {
        fatal("The global filter cannot deny all resource records\n");
    }
}


//
// Set an interface inbound filter list
//
void _set_interface_inbound_filter_list(
    interface_t *               interface,
    const filter_type_t         q_type,
    unsigned int                q_count,
    char **                     q_list,
    const filter_type_t         r_type,
    unsigned int                r_count,
    char **                     r_list)
{
    filter_list_t *             filter_list;

    // Create the list
    filter_list = filter_list_create(q_type, q_count, q_list, r_type, r_count, r_list);

    // Check if this is a duplicate of the global list
    if (filter_list == global_filter_list)
    {
        logger("Interface %s inbound filter discarded (duplicate of the global filter)\n", interface->name);
        return;
    }

    // Assign the list to the interface
    interface->inbound_filter_list = filter_list;
}


//
// Set an interface outbound filter list
//
void _set_interface_outbound_filter_list(
    interface_t *               interface,
    const filter_type_t         q_type,
    unsigned int                q_count,
    char **                     q_list,
    const filter_type_t         r_type,
    unsigned int                r_count,
    char **                     r_list)
{
    filter_list_t *             filter_list;

    // Create the list
    filter_list = filter_list_create(q_type, q_count, q_list, r_type, r_count, r_list);

    // Check if this is a duplicate of the global list
    if (filter_list == global_filter_list)
    {
        logger("Interface %s outbound filter discarded (duplicate of the global filter)\n", interface->name);
        return;
    }

    // Assign the list to the interface
    interface->outbound_filter_list = filter_list;
}


//
// Set an interface peer outbound filter list
//
void _set_interface_peer_outbound_filter_list(
    interface_t *               interface,
    interface_t *               peer,
    const filter_type_t         q_type,
    unsigned int                q_count,
    char **                     q_list,
    const filter_type_t         r_type,
    unsigned int                r_count,
    char **                     r_list)
{
    filter_list_t *             filter_list;

    // Allocate the peer outbound filter list if it doesn't exist
    if (interface->peer_outbound_filter_list == NULL)
    {
        interface->peer_outbound_filter_list = calloc(configured_interface_count, sizeof(filter_list_t *));
        if (interface->peer_outbound_filter_list == NULL)
        {
            fatal("Cannot allocate memory: %s\n", strerror(errno));
        }
    }

    // Create the list
    filter_list = filter_list_create(q_type, q_count, q_list, r_type, r_count, r_list);

    // Set the peer outbound filter list
    interface->peer_outbound_filter_list[peer->index] = filter_list;
}


//
// All code above this point treats the query and resource filters as
// completely separate lists. It is possible that the configuration will
// be expanded in the future to allow the query and resource lists to be
// specified independently, however the configuration code as it currently
// stands only allows a single list of names to be specified, with an
// option to restrict the list to either the query or resource sections.
// The code below provides the glue to support the current configuration.
//

//
// Set the global filter list
//
void set_global_filter_list(
    const filter_type_t         type,
    char **                     list,
    unsigned int                count)
{
    if (count)
    {
        if (strcmp(list[0], Q_ONLY_TOKEN) == 0 || strcmp(list[0], R_ONLY_TOKEN) == 0)
        {
            fatal("The '%s' token cannot be used in the global filter\n", list[0]);
        }
    }

     _set_global_filter_list(type, count, list, type, count, list);
}


//
// Set an interface inbound filter list
//
void set_interface_inbound_filter_list(
    interface_t *               interface,
    const filter_type_t         type,
    char **                     list,
    unsigned int                count)
{
    if (count)
    {
        if (strcmp(list[0], Q_ONLY_TOKEN) == 0)
        {
            _set_interface_inbound_filter_list(interface, type, count - 1, list + 1, (type == ALLOW) ? DENY : ALLOW, 0, NULL);
            return;
        }
        else if (strcmp(list[0], R_ONLY_TOKEN) == 0)
        {
            _set_interface_inbound_filter_list(interface, (type == ALLOW) ? DENY : ALLOW, 0, NULL, type, count - 1, list + 1);
            return;
        }
    }

    // If no query or resource only token was specified, use the same list for both
    _set_interface_inbound_filter_list(interface, type, count, list, type, count, list);
}


//
// Set an interface outbound filter list
//
void set_interface_outbound_filter_list(
    interface_t *               interface,
    const filter_type_t         type,
    char **                     list,
    unsigned int                count)
{
    if (count)
    {
        if (strcmp(list[0], Q_ONLY_TOKEN) == 0)
        {
            _set_interface_outbound_filter_list(interface, type, count - 1, list + 1, (type == ALLOW) ? DENY : ALLOW, 0, NULL);
            return;
        }
        else if (strcmp(list[0], R_ONLY_TOKEN) == 0)
        {
            _set_interface_outbound_filter_list(interface, (type == ALLOW) ? DENY : ALLOW, 0, NULL, type, count - 1, list + 1);
            return;
        }
    }

    // If no query or resource only token was specified, use the same list for both
    _set_interface_outbound_filter_list(interface, type, count, list, type, count, list);
}


//
// Set an interface peer outbound filter list
//
void set_interface_peer_outbound_filter_list(
    interface_t *               interface,
    interface_t *               peer,
    const filter_type_t         type,
    char **                     list,
    unsigned int                count)
{
    if (count)
    {
        if (strcmp(list[0], Q_ONLY_TOKEN) == 0)
        {
            _set_interface_peer_outbound_filter_list(interface, peer, type, count - 1, list + 1, (type == ALLOW) ? DENY : ALLOW, 0, NULL);
            return;
        }
        else if (strcmp(list[0], R_ONLY_TOKEN) == 0)
        {
            _set_interface_peer_outbound_filter_list(interface, peer, (type == ALLOW) ? DENY : ALLOW, 0, NULL, type, count - 1, list + 1);
            return;
        }
    }

    // If no query or resource only token was specified, use the same list for both
    _set_interface_peer_outbound_filter_list(interface, peer, type, count, list, type, count, list);
}

//
// Check if a section/name is allowed by a filter list
//
unsigned int filter_allowed(
    const filter_list_t *       filter_list,
    const filter_section_type_t section_type,
    const dns_name_t *          name)
{
    unsigned int                match;
    unsigned int                index;

    // If there is no filter, then everything is allowed
    if (filter_list == NULL)
    {
        return 1;
    }

    // If there is no name, check for a DENY ALL of the section
    if (name == NULL)
    {
        return (filter_list->type[section_type] != DENY || filter_list->count[section_type] != 0);
    }

    // Check for a ALLOW/DENY ALL filter
    if (filter_list->count[section_type] == 0)
    {
        return(filter_list->type[section_type] == ALLOW);
    }

    // Check for a match in the filter list
    match = 0;
    for (index = 0; index < filter_list->count[section_type]; index++)
    {
        if (dns_subset_match(name, filter_list->names[section_type][index]))
        {
            match = 1;
            break;
        }
    }
    if ((match && filter_list->type[section_type] == ALLOW) ||
       (!match && filter_list->type[section_type] == DENY))
    {
        return 1;
    }

    return 0;
}


//
// Check if an section/name is allowed by both a filter list and the global filter list
//
unsigned int filter_allowed_with_global(
    const filter_list_t *       filter_list,
    const filter_section_type_t section_type,
    const dns_name_t *          name)
{
    // Check the filter list
    if (filter_allowed(filter_list, section_type, name) == 0)
    {
        return 0;
    }

    // And the global filter list
    return(filter_allowed(global_filter_list, section_type, name));
}
