import idc, idautils

# Add function names based on our analysis
funcs = [
    (0xe0cfe0, 'XTEA_EncryptBlock'),
    (0xe0d060, 'XTEA_DecryptBlock'),
    (0xe0d0e0, 'XTEA_DeriveKey_XorFold16'),
    (0xe0d140, 'XTEA_EncryptBlocks'),
    (0xe0d1f0, 'XTEA_TransformBlocks8'),
    (0xd971e0, 'PlayerProfile_LoadFromStream'),
    (0xd97ca0, 'ProfileDocument_SaveToStream'),
    (0xd99580, 'sub_D99580_align8'),
    (0xdd8b70, 'sub_DD8B70_checksum'),
    (0xb88f60, 'PlayerProfileMgr_InitializeProfiles'),
    (0xb893f0, 'PlayerProfile_Constructor'),
    (0xb89db0, 'ProfileDocument_CheckStoredToken'),
    (0xb8a3a0, 'sub_B8A3A0'),
    (0xb8a490, 'SaveLocalProfileData'),
    (0xb8a7e0, 'SaveLocalProfile'),
    (0xd98310, 'PlayerProfile_SetSerializationMode'),
    (0xd99380, 'ProfileDocument_LoadFromFile'),
    (0xe25b50, 'DecryptingStream_Process'),
]

for ea, name in funcs:
    if idc.get_ea_id(ea) != idc.BADADDR:
        idc.set_name(ea, name, idc.SN_CHECK)
        print('Named %06x as %s' % (ea, name))
    else:
        print('EA %06x out of range, skipping' % ea)

# Add names for Seshat strings
string_eas = [0x12a3838, 0x12a38a4, 0x127c3dc]
for ea in string_eas:
    str_data = idc.get_strlit_contents(ea, idc.MAXSTR, '')
    if str_data:
        name = str_data.replace(chr(0), '')
        idc.set_name(ea, 'a' + name, idc.SN_CHECK)
        print('Named string %08x as %s' % (ea, name))

print('Done adding names')
