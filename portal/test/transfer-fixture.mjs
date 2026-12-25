// SPDX-License-Identifier: Apache-2.0
// Same canonical vector as the CLI and packaged worker. Keep the digest
// independent of the JavaScript implementation under test.
export const modelPreview = {
    source:'org/demo', revision:'a'.repeat(40), destination:'harbor.example.org/models/demo:' + 'a'.repeat(40),
    manifest:{
        digest:'sha256:c8121aff588d4939051c8074c2ad44c0670d94603f3b8ad7645e86e83141dd36',
        licenses:['mit'],
        files:[
            {path:'config.json', size:2, object:'git:' + 'b'.repeat(40)},
            {path:'weights/model.gguf', size:123, object:'sha256:' + 'c'.repeat(64)},
        ],
    },
};
