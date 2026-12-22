use proc_macro::TokenStream;

use crate::{compile_error, doc_attributes, items};

pub(crate) fn idempotent(item: TokenStream) -> TokenStream {
    let ast = match syn::parse2::<syn::ItemFn>(item.clone().into()) {
        Ok(ast) => ast,
        Err(e) => return compile_error(item, e),
    };

    let doc_attributes = doc_attributes(&ast);
    let asyncness = &ast.sig.asyncness;
    let (ret, name, inputs, body, attrs, vis) = items(&ast);

    let result: proc_macro2::TokenStream = quote::quote! {
        #(#doc_attributes)*
        #(#attrs)*
        #vis #asyncness fn #name(#inputs) #ret {
            let prev_count = self.count_entities();

            let _result = #body;

            let next_count = self.count_entities();
            assert_eq!(prev_count, next_count, "'{}()' leaks entities", stringify!(#name));

            _result
        }
    };
    result.into()
}

pub(crate) fn dispotent(item: TokenStream) -> TokenStream {
    let ast = match syn::parse2::<syn::ItemFn>(item.clone().into()) {
        Ok(ast) => ast,
        Err(e) => return compile_error(item, e),
    };

    let doc_attributes = doc_attributes(&ast);
    let asyncness = &ast.sig.asyncness;
    let (ret, name, inputs, body, attrs, vis) = items(&ast);

    let result: proc_macro2::TokenStream = quote::quote! {
        #(#doc_attributes)*
        #(#attrs)*
        #vis #asyncness fn #name(#inputs) #ret {
            let prev_count = self.count_entities();

            let _result = #body;

            let next_count = self.count_entities();
            assert_ne!(prev_count, next_count, "'{}()' does not create entities", stringify!(#name));

            _result
        }
    };
    result.into()
}
