// Parse inert HTML in memory. No WebView, script execution, resource loading,
// DTD expansion or secondary requests. Never splice around hidden text.
#include <libxml/HTMLparser.h>
#include <stdbool.h>
#include <string.h>

typedef void (*Snippet)(const xmlChar *, size_t, void *);
static bool tag(xmlNode *n, const char *name) {
    return xmlStrEqual(n->name, BAD_CAST name);
}
static bool skip(xmlNode *n) {
    return tag(n,"script") || tag(n,"style") || tag(n,"template") ||
        tag(n,"noscript") || tag(n,"head") || tag(n,"svg") ||
        xmlHasProp(n,BAD_CAST "hidden");
}
static bool plain(xmlNode *n) {
    for (; n; n=n->next) {
        if (n->type==XML_TEXT_NODE || n->type==XML_COMMENT_NODE) continue;
        if (n->type!=XML_ELEMENT_NODE || skip(n) ||
            !(tag(n,"span") || tag(n,"code") || tag(n,"a") || tag(n,"b") ||
              tag(n,"em") || tag(n,"strong")) || !plain(n->children)) return false;
    }
    return true;
}
static void walk(xmlNode *n, Snippet receive, void *out) {
    for (; n; n=n->next) {
        if (n->type!=XML_ELEMENT_NODE || skip(n)) continue;
        if (tag(n,"pre") || tag(n,"code")) {
            if (!plain(n->children)) continue;
            xmlChar *text=xmlNodeGetContent(n);
            if (text) {
                receive(text,xmlStrlen(text),out);
                xmlFree(text);
            }
        } else walk(n->children,receive,out);
    }
}
void static_snippets(const char *input, int length, Snippet receive, void *out) {
    htmlDocPtr page=htmlReadMemory(input,length,NULL,"UTF-8",
        HTML_PARSE_NONET | HTML_PARSE_NOERROR | HTML_PARSE_NOWARNING | HTML_PARSE_NODEFDTD);
    if (!page) return;
    walk(xmlDocGetRootElement(page),receive,out);
    xmlFreeDoc(page);
}
