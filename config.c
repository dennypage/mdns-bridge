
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
#include <stdarg.h>
#include <string.h>
#include <ctype.h>

#include "common.h"


// Limits for internal configuration arrays
#define MAX_INPUT_LINE                  16384
#define MAX_LIST_ARRAY                  1024

// Global section
#define GLOBAL_SECTION                  "[global]"

// Keys specific to the global section
#define KEY_INTERFACES                  "interfaces"
#define KEY_DISABLE_PACKET_FILTERING    "disable-packet-filtering"

// IP Keys
#define KEY_DISABLE_IPV4                "disable-ipv4"
#define KEY_DISABLE_IPV6                "disable-ipv6"

// Filter keys and tokens
#define KEY_INBOUND_FILTERS             "inbound-filters"
#define KEY_OUTBOUND_FILTERS            "outbound-filters"
#define KEY_PEER_OUTBOUND_FILTERS       "peer-outbound-filters"
#define TOKEN_ALLOW                     "<allow>"
#define TOKEN_DENY                      "<deny>"
#define TOKEN_Q_ALLOW                   "<q-allow>"
#define TOKEN_R_ALLOW                   "<r-allow>"
#define TOKEN_Q_DENY                    "<q-deny>"
#define TOKEN_R_DENY                    "<r-deny>"

// Old-style Filter keys
#define KEY_ALLOW_INBOUND_FILTERS       "allow-inbound-filters"
#define KEY_DENY_INBOUND_FILTERS        "deny-inbound-filters"
#define KEY_ALLOW_OUTBOUND_FILTERS      "allow-outbound-filters"
#define KEY_DENY_OUTBOUND_FILTERS       "deny-outbound-filters"
#define KEY_PEER_ALLOW_OUTBOUND_FILTERS "peer-allow-outbound-filters"
#define KEY_PEER_DENY_OUTBOUND_FILTERS  "peer-deny-outbound-filters"

// Filter token types
typedef enum
{
    TOKEN_TYPE_NONE                     = 0,
    TOKEN_TYPE_ALLOW                    = 1,
    TOKEN_TYPE_DENY                     = 2,
    TOKEN_TYPE_Q_ALLOW                  = 3,
    TOKEN_TYPE_Q_DENY                   = 4,
    TOKEN_TYPE_R_ALLOW                  = 5,
    TOKEN_TYPE_R_DENY                   = 6
} filter_token_type_t;

// Global config flags
static unsigned int                     global_disable_ipv4 = 0;
static unsigned int                     global_disable_ipv6 = 0;

// Current configuration line
static unsigned int                     config_lineno = 0;



//
// Log a fatal configuration error
//
__attribute__ ((format (printf, 1, 2)))
static void config_fatal(
    const char *                format,
    ...)
{
    va_list                     args;
    char                        error_str[1024];

    // Format the error string
    va_start(args, format);
    vsnprintf(error_str, sizeof(error_str), format, args);
    va_end(args);

    fatal("%s line %u: %s\n", config_filename, config_lineno, error_str);
}


//
// Trim (skip) leading whitespace from a string
//
static char * trim_leading_whitespace(
    char *                      str)
{
    while (*str && isspace((unsigned char) *str))
    {
        str += 1;
    }

    return (str);
}


//
// Trim trailing whitespace from a string
//
static void trim_trailing_whitespace(
    char *                      str)
{
    char *                      end;
    unsigned int                len;

    len = strlen(str);
    if (len == 0)
    {
        return;
    }

    end = str + len - 1;
    while (end >= str && isspace((unsigned char) *end))
    {
        *end = '\0';
        end -= 1;
    }
}


//
// Split a line into a key and value
//
static char * split_keyvalue(
    char *                      line)
{
    char *                      value;

    // Ensure it's actually an assignment
    value = strchr(line, '=');
    if (value == NULL)
    {
        config_fatal("Syntax error - missing assignment");
    }
    *value = '\0';

    // Trim the key and ensure it is not empty
    trim_trailing_whitespace(line);
    if (*line == '\0')
    {
        config_fatal("Syntax error - missing key");
    }

    // Trim the value and ensure it is not empty
    value = trim_leading_whitespace(value + 1);
    if (*value == '\0')
    {
        config_fatal("Syntax error - missing value");
    }

    return (value);
}


//
// Convert a comma separated list of strings into an array of strings
// NB: The array MUST be at least MAX_LIST_ARRAY in size
//
static unsigned int split_comma_list(
    char *                      str,
    char **                     array)
{
    unsigned int                index = 0;

    // Add the first element to the array
    array[index] = str;

    while (*str)
    {
        if (*str == ',')
        {
            if (index + 1 >= MAX_LIST_ARRAY)
            {
                config_fatal("Invalid list - elements exceed max allowed (%u)", MAX_LIST_ARRAY);
            }

            // Terminate the current element
            *str = '\0';
            trim_trailing_whitespace(array[index]);

            // Ensure the current element is not empty
            if (*array[index] == '\0')
            {
                config_fatal("Invalid list - empty element");
            }

            // Insure the next element is not empty
            str = trim_leading_whitespace(str + 1);
            if (*str == '\0')
            {
                config_fatal("Invalid list - empty element");
            }

            // Add the new element to the array
            index += 1;
            array[index] = str;
        }
        else
        {
            str += 1;
        }
    }

    return (index + 1);
}


//
// Read a line from the config file
// NB: The buffer MUST be at least MAX_INPUT_LINE in size
//
static char * read_line(
    FILE *                      fp,
    char *                      buffer)
{
    char *                      line;

    while (fgets(buffer, MAX_INPUT_LINE, fp) != NULL)
    {
        config_lineno += 1;

        // Trim leading whitespace spaces
        line = trim_leading_whitespace(buffer);

        // Ignore empty and comment lines
        if (*line == '\0' || *line == '#')
        {
            continue;
        }

        // Trim trailing whitespace
        trim_trailing_whitespace(line);
        return line;
    }

    return NULL;
}


//
// Determine if a string matches a filter token
//
static filter_token_type_t filter_token_compare(
    char *                      str)
{
    if (strcmp(str, TOKEN_ALLOW) == 0)
    {
        return TOKEN_TYPE_ALLOW;
    }
    else if (strcmp(str, TOKEN_DENY) == 0)
    {
        return TOKEN_TYPE_DENY;
    }
    else if (strcmp(str, TOKEN_Q_ALLOW) == 0)
    {
        return TOKEN_TYPE_Q_ALLOW;
    }
    else if (strcmp(str, TOKEN_Q_DENY) == 0)
    {
        return TOKEN_TYPE_Q_DENY;
    }
    else if (strcmp(str, TOKEN_R_ALLOW) == 0)
    {
        return TOKEN_TYPE_R_ALLOW;
    }
    else if (strcmp(str, TOKEN_R_DENY) == 0)
    {
        return TOKEN_TYPE_R_DENY;
    }

    return TOKEN_TYPE_NONE;
}


//
// Ensure a list has no (further) tokens
//
static void error_on_tokens(
    char **                     list_array,
    unsigned int                list_array_count,
    unsigned int                list_array_offset)
{
    unsigned int                index;

    for (index = list_array_offset; index < list_array_count; index++)
    {
        if (filter_token_compare(list_array[index]) != TOKEN_TYPE_NONE)
        {
            config_fatal("Invalid filter list - unexpected token \"%s\"\n", list_array[index]);
        }
    }
}


//
// Parse a filter list array
//
static void parse_filter_list(
    char **                     list_array,
    unsigned int                list_array_count,
    filter_type_t *             q_type,
    unsigned int *              q_count,
    char ***                    q_list,
    filter_type_t *             r_type,
    unsigned int *              r_count,
    char ***                    r_list)
{
    unsigned int                list_array_offset;
    unsigned int                index;
    filter_token_type_t         token;

    // Get the first token
    token = filter_token_compare(list_array[0]);
    if (token == TOKEN_TYPE_NONE)
    {
        config_fatal("Invalid filter list - missing allow/deny token\n");
    }
    list_array_offset = 1;

    // Single allow/deny list for both query and resource sections
    if (token == TOKEN_TYPE_ALLOW || token == TOKEN_TYPE_DENY)
    {
        // Assign both the query and resource filter lists to the same list
        *q_type = (token == TOKEN_TYPE_ALLOW) ? ALLOW : DENY;
        *q_list = &list_array[list_array_offset];
        *q_count = list_array_count - list_array_offset;
        *r_type = *q_type;
        *r_list = *q_list;
        *r_count = *q_count;

        // Ensure there are no other tokens in the list
        error_on_tokens(list_array, list_array_count, list_array_offset);
        return;
    }

    // A query allow/deny list, possibly followed by a resource allow/deny list
    if (token == TOKEN_TYPE_Q_ALLOW || token == TOKEN_TYPE_Q_DENY)
    {
        // Set the query filter list
        *q_type = (token == TOKEN_TYPE_Q_ALLOW) ? ALLOW : DENY;
        *q_list = &list_array[list_array_offset];

        // Scan for a resource token in the list
        for (index = list_array_offset; index < list_array_count; index++)
        {
            token = filter_token_compare(list_array[index]);
            if (token == TOKEN_TYPE_NONE)
            {
                continue;
            }

            // Process a resource allow/deny list
            if (token == TOKEN_TYPE_R_ALLOW || token == TOKEN_TYPE_R_DENY)
            {
                // Set the final query filter count
                *q_count = index - list_array_offset;

                // Set the resource filter list
                list_array_offset = index + 1;
                *r_type = (token == TOKEN_TYPE_R_ALLOW) ? ALLOW : DENY;
                *r_list = &list_array[list_array_offset];
                *r_count = list_array_count - list_array_offset;

                // Ensure there are no other tokens in the list
                error_on_tokens(list_array, list_array_count, list_array_offset);
                return;
            }

            // Any other token is an error
            config_fatal("Invalid filter list - unexpected token \"%s\"\n", list_array[index]);
        }

        // If no resource token was found, the query filter is the entire list
        // and the resource filter list is empty
        *q_count = list_array_count - list_array_offset;
        *r_type = ALLOW;
        *r_list = NULL;
        *r_count = 0;
    }

    // A resource allow/deny list, possibly followed by a query allow/deny list
    if (token == TOKEN_TYPE_R_ALLOW || token == TOKEN_TYPE_R_DENY)
    {
        // Set the query filter list
        *r_type = (token == TOKEN_TYPE_R_ALLOW) ? ALLOW : DENY;
        *r_list = &list_array[list_array_offset];

        // Scan for a resource token in the list
        for (index = list_array_offset; index < list_array_count; index++)
        {
            token = filter_token_compare(list_array[index]);
            if (token == TOKEN_TYPE_NONE)
            {
                continue;
            }

            // Process a query allow/deny list
            if (token == TOKEN_TYPE_Q_ALLOW || token == TOKEN_TYPE_Q_DENY)
            {
                // Set the final query filter count
                *r_count = index - list_array_offset;

                // Set the resource filter list
                list_array_offset = index + 1;
                *q_type = (token == TOKEN_TYPE_Q_ALLOW) ? ALLOW : DENY;
                *q_list = &list_array[list_array_offset];
                *q_count = list_array_count - list_array_offset;

                // Ensure there are no other tokens in the list
                error_on_tokens(list_array, list_array_count, list_array_offset);
                return;
            }

            // Any other token is an error
            config_fatal("Invalid filter list - unexpected token \"%s\"\n", list_array[index]);
        }

        // If no query token was found, the resource filter is the entire list
        // and the query filter list is empty
        *r_count = list_array_count - list_array_offset;
        *q_type = ALLOW;
        *q_list = NULL;
        *q_count = 0;
    }
}


//
// Read and process the config file
//
void read_config(void)
{
    FILE *                      fp;
    char                        buffer[MAX_INPUT_LINE];
    char *                      list_array[MAX_LIST_ARRAY];
    unsigned int                list_array_count;
    interface_t *               interface;
    interface_t *               peer;
    char *                      line;
    char *                      value;
    unsigned int                index;
    unsigned int                len;
    filter_type_t               q_type;
    unsigned int                q_count;
    char **                     q_list;
    filter_type_t               r_type;
    unsigned int                r_count;
    char **                     r_list;

    // Open the config file
    fp = fopen(config_filename, "r");
    if (fp == NULL)
    {
        fatal("Unable to open config file \"%s\"\n", config_filename);
    }

    // Ensure the global section is the first section in the config file
    line = read_line(fp, buffer);
    if ((line == NULL) || strcmp(line, GLOBAL_SECTION) != 0)
    {
        fatal("%s: File does not contain [global] as the first section\n", config_filename);
    }

    // Process the lines in the global section
    while ((line = read_line(fp, buffer)))
    {
        if (*line == '[')
        {
            break;
        }

        // Split the key/value pair
        value = split_keyvalue(line);

        if (strcmp(line, KEY_INTERFACES) == 0)
        {
            list_array_count = split_comma_list(value, list_array);
            if (list_array_count < 2)
            {
                config_fatal("A minimum of 2 interfaces are required");
            }

            // Error if an interface list was previously defined
            if (configured_interface_list)
            {
                config_fatal("Only one interface list is allowed");
            }

            // Set the interface list
            set_interface_list(list_array, list_array_count);
        }
        else if (strcmp(line, KEY_DISABLE_IPV4) == 0)
        {
            if (strcmp(value, "yes") == 0)
            {
                global_disable_ipv4 = 1;
            }
            else if (strcmp(value, "no") == 0)
            {
                global_disable_ipv4 = 0;
            }
            else
            {
                config_fatal("Invalid value for %s \"%s\"", KEY_DISABLE_IPV4, value);
            }
        }
        else if (strcmp(line, KEY_DISABLE_IPV6) == 0)
        {
            if (strcmp(value, "yes") == 0)
            {
                global_disable_ipv6 = 1;
            }
            else if (strcmp(value, "no") == 0)
            {
                global_disable_ipv6 = 0;
            }
            else
            {
                config_fatal("Invalid value for %s \"%s\"", KEY_DISABLE_IPV6, value);
            }
        }
        else if (strcmp(line, KEY_DISABLE_PACKET_FILTERING) == 0)
        {
            // Warn for disable-packet-filtering
            logger("%s line %u: WARNING: the %s option is obsolete and has been ignored\n",
                    config_filename, config_lineno, KEY_DISABLE_PACKET_FILTERING);
        }
        else if (strcmp(line, KEY_INBOUND_FILTERS) == 0)
        {
            if (global_filter_list)
            {
                config_fatal("Only one global filter list is allowed");
            }
            list_array_count = split_comma_list(value, list_array);
            parse_filter_list(list_array, list_array_count, &q_type, &q_count, &q_list, &r_type, &r_count, &r_list);
            set_global_filter_list(q_type, q_list, q_count, r_type, r_list, r_count);
        }
        else if (strcmp(line, KEY_ALLOW_INBOUND_FILTERS) == 0)
        {
            if (global_filter_list)
            {
                config_fatal("Only one global filter list is allowed");
            }

            list_array_count = split_comma_list(value, list_array);
            error_on_tokens(list_array, list_array_count, 0);
            set_global_filter_list(ALLOW, list_array, list_array_count, ALLOW, list_array, list_array_count);
        }
        else if (strcmp(line, KEY_DENY_INBOUND_FILTERS) == 0)
        {
            if (global_filter_list)
            {
                config_fatal("Only one global filter list is allowed");
            }

            list_array_count = split_comma_list(value, list_array);
            error_on_tokens(list_array, list_array_count, 0);
            set_global_filter_list(DENY, list_array, list_array_count, DENY, list_array, list_array_count);
        }
        else
        {
            config_fatal("Unknown [global] parameter \"%s\"", line);
        }
    }

    // Ensure we found an interface list
    if (configured_interface_list == NULL)
    {
        fatal("%s: [global] section missing required parameter \"%s\"\n", config_filename, KEY_INTERFACES);
    }

    // Initialize the interface IP settings to match global settings
    if (global_disable_ipv4)
    {
        for (index = 0; index < configured_interface_count; index++)
        {
            configured_interface_list[index].disable_ip[IPV4] = 1;
        }
    }
    if (global_disable_ipv6)
    {
        for (index = 0; index < configured_interface_count; index++)
        {
            configured_interface_list[index].disable_ip[IPV6] = 1;
        }
    }

    // Process lines in interface sections
    while (line && line[0] == '[')
    {
        // Ignore leading whitespace
        line = trim_leading_whitespace(line + 1);

        // Ensure the section name (interface name) is terminated
        len = strlen(line);
        if (len == 0 || line[len - 1] != ']')
        {
            config_fatal("Syntax error");
        }
        line[len - 1] = '\0';

        // Ignore trailing whitespace
        trim_trailing_whitespace(line);

        // Insure the interface name is valid
        if (strlen(line) == 0 || strpbrk(line, "[]") != NULL)
        {
            config_fatal("Syntax error");
        }

        // Find the interface
        interface = get_interface_by_name(line);
        if (interface == NULL)
        {
            config_fatal("Interface \"%s\" is not in the [global] interfaces list", line);
        }

        // Read the rest of the interface section
        while ((line = read_line(fp, buffer)))
        {
            if (*line == '[')
            {
                break;
            }

            // Split the key/value pair
            value = split_keyvalue(line);

            if (strcmp(line, KEY_DISABLE_IPV4) == 0)
            {
                if (strcmp(value, "yes") == 0)
                {
                    interface->disable_ip[IPV4] = 1;
                }
                else if (strcmp(value, "no") == 0)
                {
                    if (global_disable_ipv4)
                    {
                        config_fatal("IPv4 is globally disabled");
                    }
                    interface->disable_ip[IPV4] = 0;
                }
                else
                {
                    config_fatal("Invalid value for %s \"%s\"", KEY_DISABLE_IPV4, value);
                }
            }
            else if (strcmp(line, KEY_DISABLE_IPV6) == 0)
            {
                if (strcmp(value, "yes") == 0)
                {
                    interface->disable_ip[IPV6] = 1;
                }
                else if (strcmp(value, "no") == 0)
                {
                    if (global_disable_ipv6)
                    {
                        config_fatal("IPv6 is globally disabled");
                    }
                    interface->disable_ip[IPV6] = 0;
                }
                else
                {
                    config_fatal("Invalid value for %s \"%s\"", KEY_DISABLE_IPV6, value);
                }
            }
            else if (strcmp(line, KEY_INBOUND_FILTERS) == 0)
            {
                if (interface->inbound_filter_list)
                {
                    config_fatal("Only one inbound filter list per interface is allowed\n");
                }
                list_array_count = split_comma_list(value, list_array);
                parse_filter_list(list_array, list_array_count, &q_type, &q_count, &q_list, &r_type, &r_count, &r_list);
                set_interface_inbound_filter_list(interface, q_type, q_list, q_count, r_type, r_list, r_count);
            }
            else if (strcmp(line, KEY_OUTBOUND_FILTERS) == 0)
            {
                if (interface->outbound_filter_list)
                {
                    config_fatal("Only one outbound filter list per interface is allowed\n");
                }
                list_array_count = split_comma_list(value, list_array);
                parse_filter_list(list_array, list_array_count, &q_type, &q_count, &q_list, &r_type, &r_count, &r_list);
                set_interface_outbound_filter_list(interface, q_type, q_list, q_count, r_type, r_list, r_count);
            }
            else if (strcmp(line, KEY_PEER_OUTBOUND_FILTERS) == 0)
            {
                list_array_count = split_comma_list(value, list_array);
                if (list_array_count < 2)
                {
                    config_fatal("Missing filter");
                }

                peer = get_interface_by_name(list_array[0]);
                if (peer == NULL)
                {
                    config_fatal("Interface \"%s\" is not in the [global] interfaces list", list_array[0]);
                }
                if (peer == interface)
                {
                    config_fatal("An interface cannot have a peer outbound filter list for itself");
                }
                if (interface->peer_outbound_filter_list && interface->peer_outbound_filter_list[peer->index])
                {
                    config_fatal("Only one peer outbound filter list per peer is allowed");
                }

                parse_filter_list(&list_array[1], list_array_count - 1, &q_type, &q_count, &q_list, &r_type, &r_count, &r_list);
                set_interface_peer_outbound_filter_list(interface, peer, q_type, q_list, q_count, r_type, r_list, r_count);
            }
            else if (strcmp(line, KEY_ALLOW_INBOUND_FILTERS) == 0)
            {
                if (interface->inbound_filter_list)
                {
                    config_fatal("Only one inbound filter list per interface is allowed");
                }

                list_array_count = split_comma_list(value, list_array);
                error_on_tokens(list_array, list_array_count, 0);
                set_interface_inbound_filter_list(interface, ALLOW, list_array, list_array_count, ALLOW, list_array, list_array_count);
            }
            else if (strcmp(line, KEY_DENY_INBOUND_FILTERS) == 0)
            {
                if (interface->inbound_filter_list)
                {
                    config_fatal("Only one inbound filter list per interface is allowed");
                }

                list_array_count = split_comma_list(value, list_array);
                error_on_tokens(list_array, list_array_count, 0);
                set_interface_inbound_filter_list(interface, DENY, list_array, list_array_count, DENY, list_array, list_array_count);
            }
            else if (strcmp(line, KEY_ALLOW_OUTBOUND_FILTERS) == 0)
            {
                if (interface->outbound_filter_list)
                {
                    config_fatal("Only one outbound filter list per interface is allowed");
                }

                list_array_count = split_comma_list(value, list_array);
                error_on_tokens(list_array, list_array_count, 0);
                set_interface_outbound_filter_list(interface, ALLOW, list_array, list_array_count, ALLOW, list_array, list_array_count);
            }
            else if (strcmp(line, KEY_DENY_OUTBOUND_FILTERS) == 0)
            {
                if (interface->outbound_filter_list)
                {
                    config_fatal("Only one outbound filter list per interface is allowed");
                }

                list_array_count = split_comma_list(value, list_array);
                error_on_tokens(list_array, list_array_count, 0);
                set_interface_outbound_filter_list(interface, DENY, list_array, list_array_count, DENY, list_array, list_array_count);
            }
            else if (strcmp(line, KEY_PEER_ALLOW_OUTBOUND_FILTERS) == 0)
            {
                list_array_count = split_comma_list(value, list_array);
                if (list_array_count < 2)
                {
                    config_fatal("Missing filter");
                }

                peer = get_interface_by_name(list_array[0]);
                if (peer == NULL)
                {
                    config_fatal("Interface \"%s\" is not in the [global] interfaces list", list_array[0]);
                }
                if (peer == interface)
                {
                    config_fatal("An interface cannot have a peer outbound filter list for itself");
                }
                if (interface->peer_outbound_filter_list && interface->peer_outbound_filter_list[peer->index])
                {
                    config_fatal("Only one peer outbound filter list per peer is allowed");
                }

                error_on_tokens(&list_array[1], list_array_count - 1, 0);
                set_interface_peer_outbound_filter_list(interface, peer, ALLOW, &list_array[1], list_array_count - 1, ALLOW, &list_array[1], list_array_count - 1);
            }
            else if (strcmp(line, KEY_PEER_DENY_OUTBOUND_FILTERS) == 0)
            {
                list_array_count = split_comma_list(value, list_array);
                if (list_array_count < 2)
                {
                    config_fatal("Missing filter");
                }

                peer = get_interface_by_name(list_array[0]);
                if (peer == NULL)
                {
                    config_fatal("Interface \"%s\" is not in the [global] interfaces list", list_array[0]);
                }
                if (peer == interface)
                {
                    config_fatal("An interface cannot have a peer outbound filter list for itself");
                }
                if (interface->peer_outbound_filter_list && interface->peer_outbound_filter_list[peer->index])
                {
                    config_fatal("Only one peer outbound filter list per peer is allowed");
                }

                error_on_tokens(&list_array[1], list_array_count - 1, 0);
                set_interface_peer_outbound_filter_list(interface, peer, DENY, &list_array[1], list_array_count - 1, DENY, &list_array[1], list_array_count - 1);
            }
            else
            {
                config_fatal("Unknown interface parameter \"%s\"", line);
            }
        }
    }

    if (line != NULL)
    {
        config_fatal("Syntax error");
    }

    fclose(fp);
}


//
// Dump the configuration for human readability
//
static void print_peer_list(
    interface_t *               list[],
    unsigned int                count)
{
    unsigned int                index;

    for (index = 0; index < count; index++)
    {
        if (index < count - 1)
        {
            printf("%s, ", list[index]->name);
        }
        else
        {
            printf("%s\n", list[index]->name);
        }
    }
}


static void print_filter_list_section(
    filter_list_t *             filter_list,
    filter_section_type_t       section_type,
    int                         indent)
{
    unsigned int                index;
    unsigned char               string[DNS_MAX_NAME_LEN];

    printf("%*s%s: ", indent, "", section_type == QUERY_SECTION ? "query" : "resource");

    if (filter_list->count[section_type] == 0)
    {
        printf("(%s all)\n", filter_list->type[section_type] == ALLOW ? "allow" : "deny");
        return;
    }

    printf("(%s) ", filter_list->type[section_type] == ALLOW ? "allow" : "deny");
    for (index = 0; index < filter_list->count[section_type]; index++)
    {
        dns_labels_to_string(filter_list->names[section_type][index]->labels, filter_list->names[section_type][index]->length, string);
        if (index < filter_list->count[section_type] - 1)
        {
            printf("%s, ", string);
        }
        else
        {
            printf("%s\n", string);
        }
    }
}


static void print_filter_list(
    filter_list_t *             filter_list,
    int                         indent)
{
    unsigned int                index;
    unsigned char               string[DNS_MAX_NAME_LEN];

    if (filter_list == NULL)
    {
        printf("none (allow all)\n");
        return;
    }

    // Are the section filters the same?
    if (filter_list->type[QUERY_SECTION] == filter_list->type[RESOURCE_SECTION] &&
        filter_list->count[QUERY_SECTION] == filter_list->count[RESOURCE_SECTION] &&
        filter_list->names[QUERY_SECTION] == filter_list->names[RESOURCE_SECTION])
    {
        if (filter_list->count[QUERY_SECTION] == 0)
        {
            printf("(%s all)\n", filter_list->type[QUERY_SECTION] == ALLOW ? "allow" : "deny");
            return;
        }

        printf("(%s) ", filter_list->type[QUERY_SECTION] == ALLOW ? "allow" : "deny");
        for (index = 0; index < filter_list->count[QUERY_SECTION]; index++)
        {
            dns_labels_to_string(filter_list->names[QUERY_SECTION][index]->labels, filter_list->names[QUERY_SECTION][index]->length, string);
            if (index < filter_list->count[QUERY_SECTION] - 1)
            {
                printf("%s, ", string);
            }
            else
            {
                printf("%s\n", string);
            }
        }
        return;
    }

    // Different filters for query and resource sections
    printf("\n");
    print_filter_list_section(filter_list, QUERY_SECTION, indent + 2);
    print_filter_list_section(filter_list, RESOURCE_SECTION, indent + 2);
}

static void print_interface_ip(
    interface_t *               interface,
    ip_type_t                   ip_type)
{
    interface_t *               peer;
    interface_t *               peer2;
    dest_filter_list_t **       peer_filter_list;
    dest_filter_list_t *        peer_filter;
    filter_list_t *             filter_list;
    unsigned int                peer_filter_index;
    unsigned int                peer_index;
    unsigned int                peer2_index;
    unsigned int                count;

    if (interface->disable_ip[ip_type] == 0)
    {
        printf("    %s configuration:\n", ip_type == IPV4 ? "IPv4" : "IPv6");
        printf("      address: %s\n", ip_type == IPV4 ? interface->ipv4_addr_str : interface->ipv6_addr_str);

        // Print peer interface list
        for (peer_index = 0; peer_index < configured_interface_count; peer_index++)
        {
            peer = &configured_interface_list[peer_index];
            if (peer == interface || peer->disable_ip[ip_type])
            {
                continue;
            }
            break;
        }
        printf("      peer interfaces: %s", peer->name);
        for (peer_index = peer_index + 1; peer_index < configured_interface_count; peer_index++)
        {
            peer = &configured_interface_list[peer_index];
            if (peer == interface || peer->disable_ip[ip_type])
            {
                continue;
            }
            printf(", %s", peer->name);
        }
        printf("\n");

        // Print peer source list
        count = 1;
        for (peer_index = 0; peer_index < configured_interface_count; peer_index++)
        {
            peer = &configured_interface_list[peer_index];
            if (peer == interface || peer->disable_ip[ip_type])
            {
                continue;
            }

            filter_list = get_filter_list_for_peer(interface, peer);

            for (peer2_index = 0; peer2_index < peer_index; peer2_index++)
            {
                peer2 = &configured_interface_list[peer2_index];
                if (peer2 == interface || peer2->disable_ip[ip_type])
                {
                    continue;
                }

                // Have we already seen this filter list?
                if (get_filter_list_for_peer(interface, peer2) == filter_list)
                {
                    break;
                }
            }

            if (peer2_index >= peer_index)
            {
                printf("      source %u:\n", count++);
                printf("        interfaces: %s", peer->name);
                for (peer2_index = peer_index + 1; peer2_index < configured_interface_count; peer2_index++)
                {
                    peer2 = &configured_interface_list[peer2_index];
                    if (peer2 == interface || peer2->disable_ip[ip_type])
                    {
                        continue;
                    }

                    if (get_filter_list_for_peer(interface, peer2) == filter_list)
                    {
                        printf(", %s", peer2->name);
                    }
                }
                printf("\n        filter: ");
                print_filter_list(filter_list, 8);
            }
        }

        // Print peer destination list
        count = 1;
        peer_filter_list = interface->dest_filter_list[ip_type];
        for (peer_filter_index = 0; peer_filter_index < interface->dest_filter_count[ip_type]; peer_filter_index++)
        {
            peer_filter = peer_filter_list[peer_filter_index];

            printf("      destination %u:\n", count++);
            printf("        interfaces: ");
            print_peer_list(peer_filter->peer_list, peer_filter->peer_count);
            printf("        filter: ");
            print_filter_list(peer_filter_list[peer_filter_index]->filter, 8);
        }
    }
    else
    {
        printf("    %s configuration: disabled\n", ip_type == IPV4 ? "IPv4" : "IPv6");
    }
}

void dump_config(void)
{
    interface_t *               interface;
    unsigned int                interface_index;
    unsigned int                index;

    // Global section
    printf("\nGlobal settings:\n");
    printf("  disable ipv4 = %s\n", global_disable_ipv4 ? "true" : "false");
    printf("  disable ipv6 = %s\n", global_disable_ipv6 ? "true" : "false");

    printf("  global filter: ");
    print_filter_list(global_filter_list, 2);
    printf("\n");

    printf("Interfaces:\n");

    for (interface_index = 0; interface_index < configured_interface_count; interface_index++)
    {
        interface = &configured_interface_list[interface_index];
        printf("  %s:\n", interface->name);

        // Print interface configuration
        printf("    inbound filter: ");
        print_filter_list(interface->inbound_filter_list, 4);
        printf("    outbound filter: ");
        print_filter_list(interface->outbound_filter_list, 4);

        if (interface->peer_outbound_filter_list)
        {
            printf("    peer specific outbound filters:\n");
            for (index = 0; index < configured_interface_count; index++)
            {
                if (interface->peer_outbound_filter_list[index])
                {
                    printf("      %s: ", configured_interface_list[index].name);
                    print_filter_list(interface->peer_outbound_filter_list[index], 6);
                }
            }
        }

        // Print interface IP configuration
        print_interface_ip(interface, IPV4);
        print_interface_ip(interface, IPV6);
        printf("\n");
    }
}
