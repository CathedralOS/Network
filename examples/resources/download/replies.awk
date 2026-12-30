# The two refusal cases close with a reset. Inspect the bytes retained
# before it without promoting that TCP direction to a completed stream.
function header(hex,   line,offset,value,high,low) {
    if (length(hex)>4096) exit 1
    for (offset=1;offset<=length(hex);offset+=2) {
        high=index("0123456789abcdef",substr(hex,offset,1))-1
        low=index("0123456789abcdef",substr(hex,offset+1,1))-1
        value=16*high+low
        if (value!=13 && value!=10 && (value<32 || value>126)) exit 1
        line=line sprintf("%c",value)
    }
    return line
}
function part(status,size,interval,tag,body,   count,boundary,lines,field_index,attributes,field,name,value) {
    boundary=index(bytes,"0d0a0d0a")
    if (boundary<1 || boundary%2==0) exit 1
    count=split(header(substr(bytes,1,boundary-1)),lines,"\r\n")
    if (substr(lines[1],1,13)!="HTTP/1.1 " status " ") exit 1
    for (field_index=2;field_index<=count;field_index++) {
        field=index(lines[field_index],": ")
        if (field<=1) exit 1
        name=tolower(substr(lines[field_index],1,field-1))
        value=substr(lines[field_index],field+2)
        if (name in attributes || !length(value)) exit 1
        attributes[name]=value
    }
    if (attributes["content-length"]!=size || attributes["etag"]!=tag || attributes["content-range"]!=interval ||
        attributes["content-type"]!="application/octet-stream" || "content-encoding" in attributes ||
        "transfer-encoding" in attributes) exit 1
    bytes=substr(bytes,boundary+8)
    if (length(body)!=2*size || "x" substr(bytes,1,length(body))!="x" body) exit 1
    bytes=substr(bytes,length(body)+1)
}
{
    if (NR!=1) exit 1
    bytes=$0
    tag="\"6553f100-4025\""
    for (part_number=1;part_number<=5;part_number++) {
        size=part_number==5 ? 37 : 4096
        first=(part_number-1)*4096
        interval="bytes " first "-" (first+size-1) "/16421"
        body=""
        for (offset=0;offset<size;offset+=4) body=body "3" part_number "00ff7e"
        part(206,size,interval,mode=="missing" ? "" : tag,substr(body,1,size*2))
        if (mode!="ranges") break
    }
    if (mode=="replacement") part(200,8,"","\"6553f10a-8\"","6368616e67656421")
    if (mode=="changed") {
        body=""
        for (offset=0;offset<4096;offset++) body=body "51"
        part(206,4096,"bytes 4096-8191/16421","\"6553f100-4026\"",body)
    }
    if (length(bytes)) exit 1
}
END {if (NR!=1) exit 1}
