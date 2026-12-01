"""Author the MSI file components for an independently verified Agent projection."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import xml.etree.ElementTree as ET

from endpoint_msi_contract import check_extracted_payload
from guarddesk.endpoint_payload import METADATA
from guarddesk.update_packages import plain


WIX = 'http://wixtoolset.org/schemas/v4/wxs'


def identifier(kind, relative_path):
    digest = hashlib.sha256(relative_path.casefold().encode('utf-8')).hexdigest()
    return kind + '_' + digest[:40]


def prepare(runtime, output, *, version, manifest_sha256, publisher_sha256):
    runtime = plain(runtime)
    output = plain(output)
    if output.suffix.lower() != '.wxs' or output.is_relative_to(runtime):
        raise ValueError('Write a separate WiX source file outside the verified runtime')
    verifier = check_extracted_payload(runtime, version=version, manifest_sha256=manifest_sha256,
                                       publisher_sha256=publisher_sha256)
    # Recheck the bounded manifest read. Use the verified snapshot, not a second
    # directory search that could add unlisted files to the MSI.
    with plain(runtime / METADATA).open('rb') as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if hashlib.sha256(raw).hexdigest() != verifier['manifest_sha256']:
        raise ValueError('Agent release manifest changed during authoring')
    files = sorted([*json.loads(raw)['files'], METADATA], key=str.casefold)

    tree = ET.Element('Wix', xmlns=WIX)
    fragment = ET.SubElement(tree, 'Fragment')
    root = ET.SubElement(fragment, 'DirectoryRef', Id='GuardDeskInstallFolder')
    directories = {'': ('', root)}
    group = ET.SubElement(fragment, 'ComponentGroup', Id='GuardDeskEndpointComponents')
    for filename in files:
        path = PurePosixPath(filename)
        source = str(runtime / filename)
        if '$(' in source or '!(' in source:
            raise ValueError('Agent path cannot contain WiX variable syntax')
        parent_path = ''
        parent = root
        for segment in path.parts[:-1]:
            relative = f'{parent_path}/{segment}'.lstrip('/')
            key = relative.casefold()
            if key not in directories:
                child = ET.SubElement(parent, 'Directory', Id=identifier('Dir', relative), Name=segment)
                directories[key] = (relative, child)
            spelling, parent = directories[key]
            if spelling != relative:
                raise ValueError('Agent directory has ambiguous spelling on Windows')
            parent_path = relative
        component = ET.SubElement(group, 'Component', Id=identifier('Component', filename),
                                  Guid='*', Directory=parent.attrib['Id'])
        ET.SubElement(component, 'File', Id=identifier('File', filename), Name=path.name,
                      Source=source, KeyPath='yes')
    ET.indent(tree)
    with output.open('xb') as stream:
        ET.ElementTree(tree).write(stream, encoding='utf-8', xml_declaration=True)
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('runtime', type=Path, help='Builder-controlled, signed Agent projection')
    parser.add_argument('output', type=Path, help='New .wxs outside the input runtime')
    parser.add_argument('--version', required=True)
    parser.add_argument('--manifest-sha256', required=True, help='Independently pinned Agent release manifest')
    parser.add_argument('--publisher-sha256', required=True, help='Independently pinned publisher certificate')
    args = parser.parse_args()
    try:
        print(prepare(args.runtime, args.output, version=args.version, manifest_sha256=args.manifest_sha256,
                      publisher_sha256=args.publisher_sha256))
    except (ValueError, OSError) as exc:
        parser.exit(1, f'{exc}\n')
